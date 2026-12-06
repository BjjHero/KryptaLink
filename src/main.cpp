#include "tun.hpp"
#include "tunnel_runtime.hpp"
#include "udp_transport.hpp"
#include "vpn_frame.hpp"
#include "session_clock.hpp"

#ifdef KRYPTALINK_ENABLE_DATA_PLANE
#include "encrypted_data.hpp"
#include "secure_hub.hpp"
#include <array>
#include <filesystem>
#include <fstream>
#endif

#include <charconv>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

namespace
{
constexpr std::uint16_t kServerPort = 51820;
constexpr std::uint16_t kClientPort = 51821;
constexpr std::uint64_t kDemoSessionId = 1;

std::atomic_bool g_stop_requested{false};
static_assert(std::atomic_bool::is_always_lock_free);

void handleSignal(int) noexcept
{
    g_stop_requested.store(true, std::memory_order_relaxed);
}

void printUsage(const char *program)
{
    std::cout << "Usage:\n";
    std::cout << "  " << program << " server [client-ip]\n";
    std::cout << "  " << program << " client <server-ip>\n";
    std::cout << "  " << program
              << " tunnel <tun-name> <local-port> <peer-ip> <peer-port>"
                 " <session-id>\n";
#ifdef KRYPTALINK_ENABLE_DATA_PLANE
    std::cout << "  " << program
              << " secure-tunnel <initiator|responder> <tun-name> <local-ip> <peer-ip>"
                 " <control-port> <data-port> <session-id> <ca.pem> <cert.pem> <key.pem>"
                 " <peer-pin>\n";
    std::cout << "  " << program << " secure-tunnel --config <file> [--json]\n"
              << "  " << program << " check-config <file>\n";
    std::cout << "  " << program << " secure-hub --config <file>\n"
              << "  " << program << " check-hub-config <file>\n";
#endif
}

template <typename Unsigned>
[[nodiscard]] Unsigned parseUnsigned(const char *text, const char *label)
{
    static_assert(std::is_unsigned_v<Unsigned>);

    Unsigned value{};
    const char *const end = text + std::char_traits<char>::length(text);
    const auto [position, error] = std::from_chars(text, end, value);

    if (error != std::errc{} || position != end)
    {
        throw std::invalid_argument(std::string("invalid ") + label + ": " + text);
    }

    return value;
}

void installSignalHandlers()
{
    g_stop_requested.store(false, std::memory_order_relaxed);
    std::signal(SIGINT, handleSignal);
    std::signal(SIGTERM, handleSignal);
}

[[nodiscard]] std::string payloadText(const kryptalink::VpnFrame &frame)
{
    return std::string(frame.payload.begin(), frame.payload.end());
}

void runServer(const std::string &client_address)
{
    kryptalink::UdpTransport transport(kServerPort);
    transport.connectPeer(client_address, kClientPort);

    installSignalHandlers();

    std::cout << "Listening for KryptaLink frames on UDP port "
              << kServerPort << " from " << client_address << ':'
              << kClientPort << "...\n";

    transport.run(
        [&transport](const kryptalink::VpnFrame &frame) {
            std::cout << "Received frame: session=" << frame.session_id
                      << " sequence=" << frame.sequence
                      << " payload-bytes=" << frame.payload.size() << '\n';
            std::cout << "Payload: " << payloadText(frame) << '\n';

            static_cast<void>(transport.sendFrame(frame));
        },
        [](const kryptalink::TransportEvent &event) {
            std::cerr << "Dropped "
                      << kryptalink::transportEventName(event.kind)
                      << " (bytes=" << event.datagram_size
                      << "): " << event.detail << '\n';
        },
        [] { return g_stop_requested != 0; });

    const kryptalink::TransportStats stats = transport.stats();
    std::cout << "Server stopped: received=" << stats.received_frames
              << " sent=" << stats.sent_frames
              << " malformed=" << stats.malformed_frames
              << " oversized=" << stats.oversized_datagrams << '\n';
}

void runClient(const std::string &server_address)
{
    kryptalink::UdpTransport transport(kClientPort);
    transport.connectPeer(server_address, kServerPort);
    transport.setReceiveTimeout(std::chrono::seconds(5));

    const std::string message = "Hello from KryptaLink!";

    kryptalink::VpnFrame frame;
    frame.message_type = kryptalink::MessageType::Data;
    frame.session_id = kDemoSessionId;
    frame.sequence = 1;
    frame.payload.assign(message.begin(), message.end());

    const std::size_t sent = transport.sendFrame(frame);
    std::cout << "Sent framed datagram (" << sent << " bytes).\n";

    const kryptalink::TransportEvent event = transport.receiveOnce();

    if (event.kind == kryptalink::TransportEventKind::Timeout)
    {
        throw std::runtime_error("timed out waiting for the peer response");
    }

    if (event.kind != kryptalink::TransportEventKind::Frame)
    {
        throw std::runtime_error(
            std::string("peer returned ") +
            kryptalink::transportEventName(event.kind) + ": " + event.detail);
    }

    if (*event.frame != frame)
    {
        throw std::runtime_error("peer response did not match the sent frame");
    }

    std::cout << "Peer replied: " << payloadText(*event.frame) << '\n';
}

// Escape control bytes and non-ASCII bytes so diagnostics always produce JSON.
std::string jsonString(std::string_view value)
{
    constexpr std::string_view hex = "0123456789abcdef";
    std::string result = "\"";
    for (const char ch : value)
    {
        const auto byte = static_cast<unsigned char>(ch);
        if (ch == '"' || ch == '\\')
        {
            result += '\\';
            result += ch;
        }
        else if (byte < 32 || byte > 126)
        {
            result += "\\u00";
            result += hex[byte >> 4];
            result += hex[byte & 15];
        }
        else
        {
            result += ch;
        }
    }
    result += '"';
    return result;
}

void forwardTunnel(kryptalink::TunnelRuntime &runtime, bool json = false,
                   kryptalink::SessionClock::time_point deadline = kryptalink::SessionClock::time_point::max())
{
    runtime.run(
        [json](const kryptalink::TunnelDiagnostic &diagnostic) {
            if (json)
            {
                std::cerr << "{\"event\":\"packet_dropped\",\"reason\":"
                          << jsonString(kryptalink::tunnelDropReasonName(diagnostic.reason))
                          << "}\n";
                return;
            }
            std::cerr << "Dropped "
                      << kryptalink::tunnelDropReasonName(diagnostic.reason)
                      << ": " << diagnostic.detail << '\n';
        },
        [deadline] {
            return g_stop_requested != 0 ||
                (deadline != kryptalink::SessionClock::time_point::max() && kryptalink::SessionClock::now() >= deadline);
        });

    const kryptalink::TunnelStats stats = runtime.stats();
    if (json)
    {
        std::cout << "{\"event\":\"tunnel_stopped\",\"tun_read\":" << stats.tun_packets_read
                  << ",\"frames_sent\":" << stats.frames_sent
                  << ",\"frames_received\":" << stats.frames_received
                  << ",\"tun_written\":" << stats.tun_packets_written
                  << ",\"dropped_tun\":" << stats.dropped_tun_packets
                  << ",\"dropped_peer\":" << stats.dropped_peer_frames
                  << ",\"poll_interruptions\":" << stats.poll_interruptions << "}\n";
        return;
    }
    std::cout << "Tunnel stopped: tun-read=" << stats.tun_packets_read
              << " frames-sent=" << stats.frames_sent
              << " frames-received=" << stats.frames_received
              << " tun-written=" << stats.tun_packets_written
              << " dropped-tun=" << stats.dropped_tun_packets
              << " dropped-peer=" << stats.dropped_peer_frames << '\n';
}

void runTunnel(
    const std::string &tun_name,
    std::uint16_t local_port,
    const std::string &peer_address,
    std::uint16_t peer_port,
    std::uint64_t session_id)
{
    if (local_port == 0 || peer_port == 0)
    {
        throw std::invalid_argument("tunnel UDP ports must be nonzero");
    }

    if (session_id == 0)
    {
        throw std::invalid_argument("tunnel session ID must be nonzero");
    }

    TunDevice tun(tun_name);
    tun.create();

    kryptalink::UdpTransport transport(local_port);
    transport.connectPeer(peer_address, peer_port);

    kryptalink::TunnelRuntime runtime(tun, transport, session_id);
    installSignalHandlers();

    std::cout << "Cleartext tunnel started: interface=" << tun.name()
              << " local-port=" << local_port
              << " peer=" << peer_address << ':' << peer_port
              << " session=" << session_id << '\n';
    std::cout << "Configure the TUN address, MTU 1400, and routes in another "
                 "terminal. Press Ctrl+C to stop.\n";

    forwardTunnel(runtime);
}

#ifdef KRYPTALINK_ENABLE_DATA_PLANE
struct SecureOptions
{
    kryptalink::SessionRole role;
    std::string tun_name;
    std::string local_ip;
    std::string peer_ip;
    std::uint16_t control_port;
    std::uint16_t data_port;
    std::uint64_t session_id;
    std::string ca;
    std::string certificate;
    std::string key;
    kryptalink::CertificateFingerprint pin;
    std::string crl;
    std::chrono::seconds max_session_age;
};

constexpr std::array<std::string_view, 13> kSecureFields{
    "role", "tun_name", "local_ip", "peer_ip", "control_port", "data_port",
    "session_id", "ca", "certificate", "private_key", "peer_pin", "crl", "max_session_age_seconds",
};
using SecureFields = std::array<std::string, kSecureFields.size()>;

std::string_view trimConfig(std::string_view value)
{
    const auto first = value.find_first_not_of(" \t\r");
    if (first == std::string_view::npos)
    {
        return {};
    }
    return value.substr(first, value.find_last_not_of(" \t\r") - first + 1);
}

SecureFields readSecureFields(const std::filesystem::path &path)
{
    std::ifstream input(path, std::ios::binary);
    if (!input)
    {
        throw std::runtime_error("cannot open config: " + path.string());
    }
    constexpr std::size_t max_config = 16 * 1024;
    std::array<char, max_config + 1> bytes{};
    input.read(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    const auto size = static_cast<std::size_t>(input.gcount());
    if (input.bad() || size > max_config)
    {
        throw std::runtime_error("cannot read config or it exceeds 16 KiB");
    }
    auto remaining = std::string_view(bytes.data(), size);
    if (remaining.find('\0') != std::string_view::npos)
    {
        throw std::invalid_argument("config contains a NUL byte");
    }

    SecureFields fields;
    for (std::size_t line = 1; !remaining.empty(); ++line)
    {
        const auto end = remaining.find('\n');
        const auto entry = trimConfig(remaining.substr(0, end));
        remaining = end == std::string_view::npos ? std::string_view{} : remaining.substr(end + 1);
        if (entry.empty() || entry.front() == '#')
        {
            continue;
        }
        const auto separator = entry.find('=');
        const auto name = trimConfig(entry.substr(0, separator));
        const auto value = separator == std::string_view::npos
            ? std::string_view{} : trimConfig(entry.substr(separator + 1));
        std::size_t index = 0;
        while (index < kSecureFields.size() && kSecureFields[index] != name)
        {
            ++index;
        }
        if (index == fields.size() || value.empty() || !fields[index].empty())
        {
            throw std::invalid_argument("unknown, empty, or duplicate config field on line " +
                                        std::to_string(line));
        }
        fields[index] = value;
    }
    for (std::size_t index = 0; index < fields.size(); ++index)
    {
        if (index < 11 && fields[index].empty())
        {
            throw std::invalid_argument("missing config field: " + std::string(kSecureFields[index]));
        }
    }
    for (const auto index : {7U, 8U, 9U})
    {
        fields[index] = (path.parent_path() / fields[index]).lexically_normal().string();
    }
    if (!fields[11].empty()) fields[11] = (path.parent_path() / fields[11]).lexically_normal().string();
    return fields;
}

SecureOptions parseSecureOptions(const SecureFields &fields)
{
    using namespace kryptalink;
    const std::string_view role_text = fields[0];
    if (role_text != "initiator" && role_text != "responder")
    {
        throw std::invalid_argument("secure tunnel role must be initiator or responder");
    }
    const auto role = role_text == "responder" ? SessionRole::Responder : SessionRole::Initiator;
    const auto control_port = parseUnsigned<std::uint16_t>(fields[4].c_str(), "control port");
    const auto data_port = parseUnsigned<std::uint16_t>(fields[5].c_str(), "data port");
    const auto session_id = parseUnsigned<std::uint64_t>(fields[6].c_str(), "session ID");
    const auto max_age = fields[12].empty() ? 300U : parseUnsigned<unsigned>(fields[12].c_str(), "maximum session age");
    if (max_age < 2 || max_age > 86400)
        throw std::invalid_argument("max session age must be 2-86400 seconds");
    if (control_port == 0 || data_port == 0 || control_port == data_port || session_id == 0)
    {
        throw std::invalid_argument("secure tunnel requires different nonzero ports and a nonzero session ID");
    }
    static_cast<void>(TunDevice(fields[1]));
    static_cast<void>(sessionAddress(fields[2].c_str(), control_port));
    static_cast<void>(sessionAddress(fields[3].c_str(), control_port));
    return {role, fields[1], fields[2], fields[3], control_port, data_port, session_id,
            fields[7], fields[8], fields[9], parseFingerprint(fields[10]), fields[11], std::chrono::seconds(max_age)};
}

void runSecureTunnel(const SecureOptions &options, bool json = false)
{
    using namespace kryptalink;
    const SessionCredentials credentials{options.certificate.c_str(), options.key.c_str(),
                                         options.pin, options.crl.empty() ? nullptr : options.crl.c_str()};
    auto control = bindSessionSocket(sessionAddress(options.local_ip.c_str(), options.control_port));
    const auto remote = sessionAddress(options.peer_ip.c_str(), options.control_port);
    UdpTransport transport(options.data_port, options.local_ip);
    transport.connectPeer(options.peer_ip, options.data_port);

    installSignalHandlers();
    const auto session_deadline = SessionClock::now() + options.max_session_age;
    EncryptedData protection(options.session_id,
                             establishSession(std::move(control), remote, credentials,
                                              options.ca.c_str(), options.role,
                                              [] { return g_stop_requested.load(std::memory_order_relaxed); }));
    if (g_stop_requested != 0)
    {
        return;
    }
    if (SessionClock::now() >= session_deadline)
        throw std::runtime_error("authenticated session lifetime exhausted; restart both peers");

    TunDevice tun(options.tun_name);
    tun.create();
    TunnelRuntime runtime(tun, transport, options.session_id, &protection);
    if (json)
    {
        std::cout << "{\"event\":\"tunnel_authenticated\",\"interface\":" << jsonString(tun.name())
                  << ",\"data_port\":" << options.data_port
                  << ",\"session_id\":" << jsonString(std::to_string(options.session_id))
                  << ",\"mtu\":" << protection.plaintextLimit() << '}' << std::endl;
        forwardTunnel(runtime, true, session_deadline);
        if (SessionClock::now() >= session_deadline)
            throw std::runtime_error("authenticated session lifetime exhausted; restart both peers");
        return;
    }
    std::cout << "Secure tunnel authenticated: interface=" << tun.name()
              << " data-port=" << options.data_port << " session=" << options.session_id
              << " mtu=" << protection.plaintextLimit() << std::endl;
    forwardTunnel(runtime, false, session_deadline);
    if (SessionClock::now() >= session_deadline)
        throw std::runtime_error("authenticated session lifetime exhausted; restart both peers");
}
#endif
} // namespace

int main(int argc, char *argv[])
{
    if (argc < 2)
    {
        printUsage(argv[0]);
        return EXIT_FAILURE;
    }

    const std::string mode = argv[1];
    const bool json = mode == "secure-tunnel" && argc == 5 &&
                      std::string_view(argv[2]) == "--config" &&
                      std::string_view(argv[4]) == "--json";

    try
    {
        if (mode == "server")
        {
            const std::string client_address =
                argc >= 3 ? argv[2] : "127.0.0.1";
            runServer(client_address);
            return EXIT_SUCCESS;
        }

        if (mode == "client")
        {
            if (argc < 3)
            {
                std::cerr << "Missing server IP address.\n";
                return EXIT_FAILURE;
            }

            runClient(argv[2]);
            return EXIT_SUCCESS;
        }

        if (mode == "tunnel")
        {
            if (argc != 7)
            {
                std::cerr << "Tunnel mode requires five arguments.\n";
                printUsage(argv[0]);
                return EXIT_FAILURE;
            }

            runTunnel(
                argv[2],
                parseUnsigned<std::uint16_t>(argv[3], "local port"),
                argv[4],
                parseUnsigned<std::uint16_t>(argv[5], "peer port"),
                parseUnsigned<std::uint64_t>(argv[6], "session ID"));
            return EXIT_SUCCESS;
        }

#ifdef KRYPTALINK_ENABLE_DATA_PLANE
        if (mode == "check-hub-config" && argc == 3)
        {
            kryptalink::checkHubConfig(argv[2]);
            std::cout << "Secure hub configuration is valid.\n";
            return EXIT_SUCCESS;
        }
        if (mode == "secure-hub" && argc == 4 && std::string_view(argv[2]) == "--config")
        {
            installSignalHandlers();
            kryptalink::runSecureHub(argv[3], [] { return g_stop_requested != 0; });
            return EXIT_SUCCESS;
        }
        if (mode == "check-config" && argc == 3)
        {
            static_cast<void>(parseSecureOptions(readSecureFields(argv[2])));
            std::cout << "Secure tunnel configuration is valid.\n";
            return EXIT_SUCCESS;
        }
        if (mode == "secure-tunnel")
        {
            if (json || (argc == 4 && std::string_view(argv[2]) == "--config"))
            {
                runSecureTunnel(parseSecureOptions(readSecureFields(argv[3])), json);
                return EXIT_SUCCESS;
            }
            if (argc != 13)
            {
                printUsage(argv[0]);
                return EXIT_FAILURE;
            }
            SecureFields fields;
            for (std::size_t index = 0; index < 11; ++index)
            {
                fields[index] = argv[index + 2];
            }
            runSecureTunnel(parseSecureOptions(fields));
            return EXIT_SUCCESS;
        }
#endif

        std::cerr << "Unknown mode.\n";
        printUsage(argv[0]);
        return EXIT_FAILURE;
    }
    catch (const std::exception &error)
    {
        if (json)
        {
            std::cerr << "{\"event\":\"tunnel_failed\",\"detail\":"
                      << jsonString(error.what()) << "}\n";
            return EXIT_FAILURE;
        }
        std::cerr << "Fatal error: " << error.what() << '\n';
        return EXIT_FAILURE;
    }
}
