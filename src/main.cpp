#include "tun.hpp"
#include "tunnel_runtime.hpp"
#include "udp_transport.hpp"
#include "vpn_frame.hpp"

#include <charconv>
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
#include <type_traits>

namespace
{
constexpr std::uint16_t kServerPort = 51820;
constexpr std::uint16_t kClientPort = 51821;
constexpr std::uint64_t kDemoSessionId = 1;

volatile std::sig_atomic_t g_stop_requested = 0;

void handleSignal(int) noexcept
{
    g_stop_requested = 1;
}

void printUsage(const char *program)
{
    std::cout << "Usage:\n";
    std::cout << "  " << program << " server [client-ip]\n";
    std::cout << "  " << program << " client <server-ip>\n";
    std::cout << "  " << program
              << " tunnel <tun-name> <local-port> <peer-ip> <peer-port>"
                 " <session-id>\n";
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
    g_stop_requested = 0;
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

    runtime.run(
        [](const kryptalink::TunnelDiagnostic &diagnostic) {
            std::cerr << "Dropped "
                      << kryptalink::tunnelDropReasonName(diagnostic.reason)
                      << ": " << diagnostic.detail << '\n';
        },
        [] { return g_stop_requested != 0; });

    const kryptalink::TunnelStats stats = runtime.stats();
    std::cout << "Tunnel stopped: tun-read=" << stats.tun_packets_read
              << " frames-sent=" << stats.frames_sent
              << " frames-received=" << stats.frames_received
              << " tun-written=" << stats.tun_packets_written
              << " dropped-tun=" << stats.dropped_tun_packets
              << " dropped-peer=" << stats.dropped_peer_frames << '\n';
}
} // namespace

int main(int argc, char *argv[])
{
    if (argc < 2)
    {
        printUsage(argv[0]);
        return EXIT_FAILURE;
    }

    const std::string mode = argv[1];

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

        std::cerr << "Unknown mode.\n";
        printUsage(argv[0]);
        return EXIT_FAILURE;
    }
    catch (const std::exception &error)
    {
        std::cerr << "Fatal error: " << error.what() << '\n';
        return EXIT_FAILURE;
    }
}
