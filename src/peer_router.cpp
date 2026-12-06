#include "peer_router.hpp"
#include "ipv4_packet.hpp"

#include <arpa/inet.h>
#include <set>
#include <stdexcept>

namespace kryptalink
{
namespace
{
Ipv4Address addressAt(std::span<const std::uint8_t> packet, std::size_t offset)
{
    return (static_cast<Ipv4Address>(packet[offset]) << 24) |
           (static_cast<Ipv4Address>(packet[offset + 1]) << 16) |
           (static_cast<Ipv4Address>(packet[offset + 2]) << 8) | packet[offset + 3];
}

bool unicast(Ipv4Address address)
{
    return address != 0 && (address >> 24) != 127 && (address >> 24) != 0 &&
           (address >> 24) < 224;
}
} // namespace

Ipv4Address parseIpv4Address(const std::string &text)
{
    in_addr address{};
    if (::inet_pton(AF_INET, text.c_str(), &address) != 1 || !unicast(ntohl(address.s_addr)))
    {
        throw std::invalid_argument("expected a unicast IPv4 address: " + text);
    }
    return ntohl(address.s_addr);
}

PeerRouter::PeerRouter(Ipv4Address local, std::vector<PeerRoute> routes,
                       std::chrono::seconds idle_timeout, std::chrono::seconds max_session_age)
    : m_local(local), m_idle_timeout(idle_timeout), m_max_session_age(max_session_age)
{
    if (!unicast(local) || routes.empty() || routes.size() > 32 || idle_timeout.count() < 1 ||
        max_session_age.count() < 2 || max_session_age.count() > 86400)
    {
        throw std::invalid_argument("router requires a local unicast IP, 1-32 peers and positive idle timeout");
    }
    std::set<Ipv4Address> addresses;
    std::set<std::uint64_t> sessions;
    for (const auto &route : routes)
    {
        if (!unicast(route.address) || route.address == local || route.session_id == 0 ||
            !addresses.insert(route.address).second || !sessions.insert(route.session_id).second)
        {
            throw std::invalid_argument("peer routes require unique unicast IPs and nonzero session IDs");
        }
        m_peers.push_back(Peer{route, nullptr, {}, {}});
    }
}

void PeerRouter::install(std::size_t peer, SessionKeys keys, Clock::time_point now,
                          std::optional<Clock::time_point> handshake_started)
{
    auto &entry = m_peers.at(peer);
    if (handshake_started && *handshake_started > now)
        throw std::invalid_argument("authentication start cannot be in the future");
    auto replacement = std::make_unique<EncryptedData>(entry.route.session_id, std::move(keys));
    entry.protection = std::move(replacement);
    entry.deadline = now + m_idle_timeout;
    entry.authenticated_until = handshake_started.value_or(now) + m_max_session_age;
}

void PeerRouter::retire(std::size_t peer)
{
    m_peers.at(peer).protection.reset();
}

bool PeerRouter::rekeyRecommended(std::size_t peer) const
{
    const auto &entry = m_peers.at(peer);
    return entry.protection && entry.protection->rekeyRecommended();
}

bool PeerRouter::active(std::size_t peer, Clock::time_point now)
{
    auto &entry = m_peers.at(peer);
    if (now >= entry.deadline || now >= entry.authenticated_until)
    {
        entry.protection.reset();
    }
    return static_cast<bool>(entry.protection);
}

std::optional<RoutedDatagram> PeerRouter::seal(
    std::span<const std::uint8_t> packet, Clock::time_point now)
{
    if (packet.size() > kMaxEncryptedPlaintext || validateIpv4Packet(packet) ||
        addressAt(packet, 12) != m_local)
    {
        return std::nullopt;
    }
    for (std::size_t index = 0; index < m_peers.size(); ++index)
    {
        auto &entry = m_peers[index];
        if (entry.route.address == addressAt(packet, 16) && active(index, now))
        {
            try
            {
                auto wire = entry.protection->seal(packet);
                entry.deadline = now + m_idle_timeout;
                return RoutedDatagram{index, std::move(wire)};
            }
            catch (const std::overflow_error &)
            {
                retire(index); // Never reuse a nonce; schedule fresh keys instead.
                return std::nullopt;
            }
        }
    }
    return std::nullopt;
}

std::optional<std::vector<std::uint8_t>> PeerRouter::open(
    std::size_t peer, std::span<const std::uint8_t> datagram, Clock::time_point now)
{
    if (!active(peer, now))
    {
        return std::nullopt;
    }
    auto &entry = m_peers.at(peer);
    auto packet = entry.protection->open(datagram);
    if (!packet || validateIpv4Packet(*packet) || addressAt(*packet, 12) != entry.route.address ||
        addressAt(*packet, 16) != m_local)
    {
        return std::nullopt;
    }
    entry.deadline = now + m_idle_timeout;
    return packet;
}
} // namespace kryptalink
