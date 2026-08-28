#include "udp_transport.hpp"
#include "vpn_frame.hpp"

#include <chrono>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <string>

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
}

[[nodiscard]] std::string payloadText(const kryptalink::VpnFrame &frame)
{
    return std::string(frame.payload.begin(), frame.payload.end());
}

void runServer(const std::string &client_address)
{
    kryptalink::UdpTransport transport(kServerPort);
    transport.connectPeer(client_address, kClientPort);

    g_stop_requested = 0;
    std::signal(SIGINT, handleSignal);
    std::signal(SIGTERM, handleSignal);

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
