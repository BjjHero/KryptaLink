#include "secure_hub.hpp"
#include "handshake_backoff.hpp"
#include "peer_router.hpp"
#include "tun.hpp"
#include "udp_transport.hpp"

#include <poll.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <filesystem>
#include <fstream>
#include <future>
#include <iostream>
#include <map>
#include <random>
#include <set>
#include <stdexcept>
#include <system_error>

namespace kryptalink
{
namespace
{
using Clock = PeerRouter::Clock;
using namespace std::chrono_literals;

struct PeerConfig
{
    SessionRole role;
    std::string ip;
    std::uint16_t control_port;
    std::uint16_t data_port;
    PeerRoute route;
    CertificateFingerprint pin;
};

struct HubConfig
{
    std::string tun;
    std::string ip;
    Ipv4Address tunnel_ip;
    std::string ca, certificate, key;
    std::string crl;
    std::chrono::seconds idle_timeout;
    std::chrono::seconds rekey_interval;
    std::chrono::seconds max_session_age;
    std::vector<PeerConfig> peers;
};

std::string trim(std::string value)
{
    const auto first = value.find_first_not_of(" \t\r");
    if (first == std::string::npos)
    {
        return {};
    }
    return value.substr(first, value.find_last_not_of(" \t\r") - first + 1);
}

template<typename T>
T number(const std::string &text)
{
    T value{};
    const auto result = std::from_chars(text.data(), text.data() + text.size(), value);
    if (result.ec != std::errc{} || result.ptr != text.data() + text.size() || value == 0)
    {
        throw std::invalid_argument("hub config requires a positive integer: " + text);
    }
    return value;
}

HubConfig readConfig(const std::string &filename)
{
    std::ifstream file(filename, std::ios::binary);
    if (!file)
    {
        throw std::runtime_error("cannot open hub configuration: " + filename);
    }
    std::array<char, 16385> bytes{};
    file.read(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    const auto count = static_cast<std::size_t>(file.gcount());
    if (file.bad() || count > 16384 || std::find(bytes.begin(), bytes.begin() +
        static_cast<std::ptrdiff_t>(count), '\0') != bytes.begin() + static_cast<std::ptrdiff_t>(count))
    {
        throw std::invalid_argument("hub config must be at most 16 KiB with no NUL bytes");
    }
    std::map<std::string, std::string> settings;
    std::vector<std::string> peers;
    std::string remaining(bytes.data(), count);
    while (!remaining.empty())
    {
        const auto newline = remaining.find('\n');
        const auto line = trim(remaining.substr(0, newline));
        remaining = newline == std::string::npos ? "" : remaining.substr(newline + 1);
        if (line.empty() || line.front() == '#')
        {
            continue;
        }
        const auto equals = line.find('=');
        const auto key = trim(line.substr(0, equals));
        const auto value = equals == std::string::npos ? "" : trim(line.substr(equals + 1));
        if (value.empty())
        {
            throw std::invalid_argument("empty hub configuration value");
        }
        if (key == "peer")
        {
            peers.push_back(value);
            continue;
        }
        const std::set<std::string> allowed{"tun_name", "local_ip", "tunnel_ip", "ca",
            "certificate", "private_key", "idle_timeout_seconds", "rekey_interval_seconds", "crl", "max_session_age_seconds"};
        if (!allowed.contains(key) || !settings.emplace(key, value).second)
        {
            throw std::invalid_argument("unknown or duplicate hub field: " + key);
        }
    }
    const auto required_count = 7U + (settings.contains("rekey_interval_seconds") ? 1U : 0U)
        + (settings.contains("crl") ? 1U : 0U) + (settings.contains("max_session_age_seconds") ? 1U : 0U);
    if (settings.size() != required_count || peers.empty() || peers.size() > 32)
    {
        throw std::invalid_argument("hub config requires seven settings and 1-32 peer entries");
    }
    const auto tun = settings.at("tun_name");
    if (tun.empty() || tun.size() > 15 || tun.find_first_not_of(
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") != std::string::npos)
    {
        throw std::invalid_argument("hub TUN name must contain 1-15 letters, digits, underscores or hyphens");
    }
    const auto idle = number<unsigned>(settings.at("idle_timeout_seconds"));
    const auto max_age = settings.contains("max_session_age_seconds")
        ? number<unsigned>(settings.at("max_session_age_seconds")) : 300U;
    if (max_age < 2 || max_age > 86400) throw std::invalid_argument("max session age must be 2-86400 seconds");
    const auto rekey = settings.contains("rekey_interval_seconds")
        ? number<unsigned>(settings.at("rekey_interval_seconds")) : 300U;
    if (rekey > 86400) throw std::invalid_argument("hub rekey interval must be 1-86400 seconds");
    if (idle > 86400)
    {
        throw std::invalid_argument("hub idle timeout must be 1-86400 seconds");
    }
    auto path = [&](const char *field) {
        return (std::filesystem::path(filename).parent_path() / settings.at(field)).lexically_normal().string();
    };
    HubConfig config{tun, settings.at("local_ip"), parseIpv4Address(settings.at("tunnel_ip")),
        path("ca"), path("certificate"), path("private_key"), settings.contains("crl") ? path("crl") : "", std::chrono::seconds(idle),
        std::chrono::seconds(rekey), std::chrono::seconds(max_age), {}};
    static_cast<void>(sessionAddress(config.ip.c_str(), 1));
    std::set<std::uint16_t> ports;
    std::set<CertificateFingerprint> pins;
    for (auto entry : peers)
    {
        std::vector<std::string> fields;
        while (true)
        {
            const auto comma = entry.find(',');
            fields.push_back(trim(entry.substr(0, comma)));
            if (comma == std::string::npos) break;
            entry = entry.substr(comma + 1);
        }
        if (fields.size() != 7 || (fields[0] != "initiator" && fields[0] != "responder"))
        {
            throw std::invalid_argument("peer requires role,underlay-ip,control-port,data-port,session-id,tunnel-ip,pin");
        }
        const auto control = number<std::uint16_t>(fields[2]);
        const auto data = number<std::uint16_t>(fields[3]);
        const auto pin = parseFingerprint(fields[6]);
        if (!ports.insert(control).second || !ports.insert(data).second || !pins.insert(pin).second)
        {
            throw std::invalid_argument("each hub peer requires distinct local ports and a distinct certificate pin");
        }
        static_cast<void>(sessionAddress(fields[1].c_str(), control));
        config.peers.push_back({fields[0] == "initiator" ? SessionRole::Initiator : SessionRole::Responder,
            fields[1], control, data, {parseIpv4Address(fields[5]), number<std::uint64_t>(fields[4])}, pin});
    }
    std::vector<PeerRoute> routes;
    for (const auto &peer : config.peers) routes.push_back(peer.route);
    static_cast<void>(PeerRouter(config.tunnel_ip, std::move(routes), config.idle_timeout, config.max_session_age));
    return config;
}

std::string quote(const std::string &text)
{
    constexpr char hex[] = "0123456789abcdef";
    std::string result = "\"";
    for (const char raw : text)
    {
        const auto ch = static_cast<unsigned char>(raw);
        if (ch == '"' || ch == '\\') result += '\\';
        if (ch < 32)
        {
            result += "\\u00";
            result += hex[ch >> 4];
            result += hex[ch & 15];
        }
        else result += static_cast<char>(ch);
    }
    return result + '"';
}

void event(const char *name, std::size_t peer, const std::string &detail = "")
{
    std::cout << "{\"event\":\"" << name << "\",\"peer\":" << peer;
    if (!detail.empty()) std::cout << ",\"detail\":" << quote(detail);
    std::cout << '}' << std::endl;
}

bool peerUnreachable(const std::system_error &error)
{
    const auto code = error.code().value();
    return code == ECONNREFUSED || code == EHOSTUNREACH || code == ENETUNREACH;
}
} // namespace

void checkHubConfig(const std::string &path)
{
    static_cast<void>(readConfig(path));
}

void runSecureHub(const std::string &path, const std::function<bool()> &stop)
{
    const auto config = readConfig(path);
    std::vector<PeerRoute> routes;
    for (const auto &peer : config.peers) routes.push_back(peer.route);
    PeerRouter router(config.tunnel_ip, std::move(routes), config.idle_timeout, config.max_session_age);
    TunDevice tun(config.tun);
    tun.create();
    struct Worker
    {
        std::unique_ptr<UdpTransport> transport;
        std::future<SessionKeys> handshake;
        Clock::time_point retry_at{};
        Clock::time_point rekey_at{};
        Clock::time_point handshake_started{};
        HandshakeBackoff backoff;
        bool was_active{false};
    };
    std::vector<Worker> workers(config.peers.size());
    std::mt19937 retry_random(std::random_device{}());
    std::uniform_int_distribution<unsigned> retry_jitter(0, 1000);
    std::vector<pollfd> descriptors{{tun.fd(), POLLIN, 0}};
    for (std::size_t index = 0; index < workers.size(); ++index)
    {
        const auto &peer = config.peers[index];
        auto transport = std::make_unique<UdpTransport>(peer.data_port, config.ip);
        transport->connectPeer(peer.ip, peer.data_port);
        transport->setReceiveTimeout(10ms);
        descriptors.push_back({transport->fd(), POLLIN, 0});
        workers[index].transport = std::move(transport);
    }
    std::uint64_t delivered = 0, sent = 0, dropped = 0;
    std::cout << "{\"event\":\"hub_started\",\"peers\":" << workers.size() << '}' << std::endl;
    while (!stop())
    {
        const auto now = Clock::now();
        for (std::size_t index = 0; index < workers.size(); ++index)
        {
            auto &worker = workers[index];
            if (worker.handshake.valid() && worker.handshake.wait_for(0ms) == std::future_status::ready)
            {
                try
                {
                    router.install(index, worker.handshake.get(), now, worker.handshake_started);
                    if (!router.active(index, now))
                    {
                        worker.retry_at = now;
                        event("peer_authentication_expired", index);
                        continue;
                    }
                    worker.backoff.succeeded();
                    worker.rekey_at = worker.handshake_started + std::min(
                        std::chrono::duration_cast<std::chrono::milliseconds>(config.rekey_interval),
                        std::chrono::duration_cast<std::chrono::milliseconds>(config.max_session_age) / 2);
                    worker.retry_at = now;
                    event("peer_authenticated", index);
                }
                catch (const SessionTimeout &error)
                {
                    // An active responder renews its listener after a quiet
                    // deadline without delaying the next legitimate rekey.
                    if (config.peers[index].role == SessionRole::Responder && router.active(index, now))
                    {
                        worker.retry_at = now;
                    }
                    else
                    {
                        worker.retry_at = now + worker.backoff.failed(retry_jitter(retry_random));
                        event("peer_handshake_failed", index, error.what());
                    }
                }
                catch (const std::exception &error)
                {
                    worker.retry_at = now + worker.backoff.failed(retry_jitter(retry_random));
                    event("peer_handshake_failed", index, error.what());
                }
            }
            const bool active = router.active(index, now);
            if (worker.was_active && !active) event("peer_expired", index);
            worker.was_active = active;
            const bool responder = config.peers[index].role == SessionRole::Responder;
            const bool renewal_due = now >= worker.rekey_at || router.rekeyRecommended(index);
            if ((!active || responder || renewal_due) && !worker.handshake.valid() && now >= worker.retry_at)
            {
                const auto peer = config.peers[index];
                worker.handshake_started = Clock::now();
                worker.handshake = std::async(std::launch::async, [peer, &config, &stop] {
                    const SessionCredentials credentials{config.certificate.c_str(), config.key.c_str(), peer.pin,
                        config.crl.empty() ? nullptr : config.crl.c_str()};
                    return establishSession(bindSessionSocket(sessionAddress(config.ip.c_str(), peer.control_port)),
                        sessionAddress(peer.ip.c_str(), peer.control_port), credentials, config.ca.c_str(), peer.role, stop);
                });
            }
        }
        const int ready = ::poll(descriptors.data(), descriptors.size(), 100);
        if (ready < 0)
        {
            if (errno == EINTR) continue;
            throw std::system_error(errno, std::generic_category(), "hub poll failed");
        }
        if ((descriptors[0].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0)
        {
            throw std::runtime_error("hub TUN descriptor failed");
        }
        if ((descriptors[0].revents & POLLIN) != 0)
        {
            std::array<std::uint8_t, 65535> packet{};
            const auto size = tun.readPacket(packet);
            const auto routed = router.seal(std::span(packet).first(size), Clock::now());
            if (routed)
            {
                try
                {
                    static_cast<void>(workers[routed->peer].transport->sendDatagram(routed->wire));
                    ++sent;
                }
                catch (const std::system_error &error)
                {
                    if (!peerUnreachable(error) && error.code().value() != EINTR) throw;
                    router.retire(routed->peer);
                    event("peer_transport_failed", routed->peer, error.what());
                    ++dropped;
                }
            }
            else ++dropped;
        }
        for (std::size_t index = 0; index < workers.size(); ++index)
        {
            if ((descriptors[index + 1].revents & (POLLNVAL | POLLHUP)) != 0)
            {
                throw std::runtime_error("hub UDP descriptor failed");
            }
            if ((descriptors[index + 1].revents & (POLLIN | POLLERR)) == 0) continue;
            TransportEvent received;
            try
            {
                received = workers[index].transport->receiveOnce(true);
            }
            catch (const std::system_error &error)
            {
                if (error.code().value() == EINTR) continue;
                if (!peerUnreachable(error)) throw;
                router.retire(index);
                event("peer_transport_failed", index, error.what());
                ++dropped;
                continue;
            }
            const auto packet = router.open(index, received.wire, Clock::now());
            if (packet)
            {
                tun.writePacket(*packet);
                ++delivered;
            }
            else ++dropped;
        }
    }
    // Cancellation interrupts pending handshakes; join before reporting shutdown.
    workers.clear();
    std::cout << "{\"event\":\"hub_stopped\",\"sent\":" << sent << ",\"delivered\":" << delivered
              << ",\"dropped\":" << dropped << '}' << std::endl;
}
} // namespace kryptalink
