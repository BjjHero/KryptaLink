#pragma once

#include "encrypted_data.hpp"

#include <chrono>
#include <memory>

namespace kryptalink
{
using Ipv4Address = std::uint32_t; // Network-order octets represented as a host integer.
[[nodiscard]] Ipv4Address parseIpv4Address(const std::string &text);

struct PeerRoute
{
    Ipv4Address address;
    std::uint64_t session_id;
};

struct RoutedDatagram
{
    std::size_t peer;
    std::vector<std::uint8_t> wire;
};

// Single-threaded data-plane owner. Handshake workers hand fresh keys to this
// owner; they never access packet counters, replay state or live protection.
class PeerRouter
{
public:
    using Clock = std::chrono::steady_clock;
    PeerRouter(Ipv4Address local, std::vector<PeerRoute> routes,
               std::chrono::seconds idle_timeout);
    void install(std::size_t peer, SessionKeys keys, Clock::time_point now);
    void retire(std::size_t peer);
    [[nodiscard]] bool rekeyRecommended(std::size_t peer) const;
    [[nodiscard]] bool active(std::size_t peer, Clock::time_point now);
    [[nodiscard]] std::optional<RoutedDatagram> seal(
        std::span<const std::uint8_t> packet, Clock::time_point now);
    [[nodiscard]] std::optional<std::vector<std::uint8_t>> open(
        std::size_t peer, std::span<const std::uint8_t> datagram, Clock::time_point now);

private:
    struct Peer
    {
        PeerRoute route;
        std::unique_ptr<EncryptedData> protection;
        Clock::time_point deadline{};
    };
    Ipv4Address m_local;
    std::chrono::seconds m_idle_timeout;
    std::vector<Peer> m_peers;
};
} // namespace kryptalink
