#include "udp_socket.hpp"
#include "udp_transport.hpp"
#include "vpn_frame.hpp"

#include <arpa/inet.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace
{
using kryptalink::MessageType;
using kryptalink::TransportEventKind;
using kryptalink::TransportStats;
using kryptalink::UdpTransport;
using kryptalink::VpnFrame;

void require(bool condition, const std::string &message)
{
    if (!condition)
    {
        throw std::runtime_error(message);
    }
}

template <typename Exception, typename Function>
void requireThrows(Function &&function, const std::string &message)
{
    try
    {
        std::forward<Function>(function)();
    }
    catch (const Exception &)
    {
        return;
    }

    throw std::runtime_error(message);
}

[[nodiscard]] std::uint16_t endpointPort(const UdpEndpoint &endpoint)
{
    return ntohs(endpoint.address.sin_port);
}

void connectTransports(UdpTransport &first, UdpTransport &second)
{
    first.connectPeer("127.0.0.1", endpointPort(second.localEndpoint()));
    second.connectPeer("127.0.0.1", endpointPort(first.localEndpoint()));
}

void connectRawPeer(UdpTransport &transport, UdpSocket &peer)
{
    peer.bind(0);
    transport.connectPeer("127.0.0.1", endpointPort(peer.localEndpoint()));
    peer.connect("127.0.0.1", endpointPort(transport.localEndpoint()));
}

[[nodiscard]] VpnFrame exampleFrame(
    std::uint64_t sequence = 1,
    std::string payload = "transport-test")
{
    VpnFrame frame;
    frame.message_type = MessageType::Data;
    frame.session_id = 0x12345678ULL;
    frame.sequence = sequence;
    frame.payload.assign(payload.begin(), payload.end());
    return frame;
}

void test_peer_must_be_configured()
{
    UdpTransport transport(0);
    const VpnFrame frame = exampleFrame();

    requireThrows<std::invalid_argument>(
        [&transport] { transport.connectPeer("127.0.0.1", 0); },
        "peer port zero must be rejected");

    requireThrows<std::logic_error>(
        [&transport, &frame] {
            static_cast<void>(transport.sendFrame(frame));
        },
        "sending without a configured peer must fail");
    requireThrows<std::logic_error>(
        [&transport] { static_cast<void>(transport.receiveOnce()); },
        "receiving without a configured peer must fail");
}

void test_two_transports_exchange_a_frame()
{
    UdpTransport sender(0);
    UdpTransport receiver(0);
    connectTransports(sender, receiver);
    receiver.setReceiveTimeout(std::chrono::seconds(1));

    const VpnFrame expected = exampleFrame();
    const std::size_t sent = sender.sendFrame(expected);
    const kryptalink::TransportEvent event = receiver.receiveOnce();

    require(sent == kryptalink::kFrameHeaderSize + expected.payload.size(),
            "transport send must report the complete encoded frame size");
    require(event.kind == TransportEventKind::Frame,
            "transport must dispatch a valid frame");
    require(event.frame == expected,
            "transport must preserve the complete frame");

    const TransportStats sender_stats = sender.stats();
    const TransportStats receiver_stats = receiver.stats();
    require(sender_stats.sent_frames == 1,
            "sender statistics must count the frame");
    require(receiver_stats.received_frames == 1,
            "receiver statistics must count the frame");
}

void test_receive_timeout_is_a_normal_event()
{
    UdpTransport first(0);
    UdpTransport second(0);
    connectTransports(first, second);
    first.setReceiveTimeout(std::chrono::milliseconds(25));

    const kryptalink::TransportEvent event = first.receiveOnce();

    require(event.kind == TransportEventKind::Timeout,
            "an expired receive timeout must be a transport event");
    require(first.stats().receive_timeouts == 1,
            "transport statistics must count receive timeouts");
}

void test_transport_requires_a_positive_poll_interval()
{
    UdpTransport transport(0);

    requireThrows<std::invalid_argument>(
        [&transport] {
            transport.setReceiveTimeout(std::chrono::milliseconds(0));
        },
        "zero transport timeout must be rejected");
    requireThrows<std::invalid_argument>(
        [&transport] {
            transport.setReceiveTimeout(std::chrono::milliseconds(-1));
        },
        "negative transport timeout must be rejected");
}

void test_malformed_and_oversized_datagrams_are_classified()
{
    UdpTransport receiver(0);
    UdpSocket peer;
    connectRawPeer(receiver, peer);
    receiver.setReceiveTimeout(std::chrono::seconds(1));

    const std::array<std::uint8_t, 3> malformed{'b', 'a', 'd'};
    static_cast<void>(peer.send(malformed.data(), malformed.size()));
    const kryptalink::TransportEvent malformed_event = receiver.receiveOnce();

    require(malformed_event.kind == TransportEventKind::MalformedFrame,
            "short protocol input must be classified as malformed");
    require(malformed_event.frame_error.has_value(),
            "malformed input must preserve its parser error category");
    require(*malformed_event.frame_error ==
                kryptalink::FrameErrorCode::TruncatedHeader,
            "malformed input must preserve the exact parser error category");

    const std::vector<std::uint8_t> oversized(kryptalink::kMaxFrameSize + 1);
    static_cast<void>(peer.send(oversized.data(), oversized.size()));
    const kryptalink::TransportEvent oversized_event = receiver.receiveOnce();

    require(oversized_event.kind == TransportEventKind::OversizedDatagram,
            "oversized input must be rejected before parsing");
    require(oversized_event.datagram_size == oversized.size(),
            "oversized diagnostics must preserve the full datagram size");

    const TransportStats stats = receiver.stats();
    require(stats.malformed_frames == 1,
            "transport statistics must count malformed frames");
    require(stats.oversized_datagrams == 1,
            "transport statistics must count oversized datagrams");
}

void test_run_reports_bad_input_then_dispatches_valid_frame()
{
    UdpTransport receiver(0);
    UdpSocket peer;
    connectRawPeer(receiver, peer);
    receiver.setReceiveTimeout(std::chrono::seconds(1));

    const std::array<std::uint8_t, 1> malformed{0};
    static_cast<void>(peer.send(malformed.data(), malformed.size()));

    const VpnFrame expected = exampleFrame(9, "dispatch-test");
    const std::vector<std::uint8_t> encoded =
        kryptalink::serializeFrame(expected);
    static_cast<void>(peer.send(encoded.data(), encoded.size()));

    std::size_t diagnostic_count = 0;
    std::size_t frame_count = 0;
    VpnFrame actual;

    receiver.run(
        [&receiver, &frame_count, &actual](const VpnFrame &frame) {
            ++frame_count;
            actual = frame;
            receiver.requestStop();
        },
        [&diagnostic_count](const kryptalink::TransportEvent &event) {
            require(event.kind == TransportEventKind::MalformedFrame,
                    "run diagnostics must receive malformed input");
            ++diagnostic_count;
        });

    require(diagnostic_count == 1,
            "run must report malformed input exactly once");
    require(frame_count == 1,
            "run must continue and dispatch the following valid frame");
    require(actual == expected,
            "run must dispatch the complete valid frame");
    require(receiver.stopRequested(),
            "a frame handler must be able to request graceful shutdown");
}

void test_pre_requested_stop_avoids_receive_blocking()
{
    UdpTransport first(0);
    UdpTransport second(0);
    connectTransports(first, second);
    first.requestStop();

    std::size_t frame_count = 0;
    first.run([&frame_count](const VpnFrame &) { ++frame_count; });

    require(frame_count == 0,
            "a pre-requested stop must prevent frame dispatch");
    require(first.stats().receive_timeouts == 0,
            "a pre-requested stop must return before polling the socket");
}

void test_connected_transport_filters_other_senders()
{
    UdpTransport receiver(0);
    UdpSocket designated_peer;
    connectRawPeer(receiver, designated_peer);
    receiver.setReceiveTimeout(std::chrono::seconds(1));

    UdpSocket unrelated_sender;
    unrelated_sender.connect(
        "127.0.0.1", endpointPort(receiver.localEndpoint()));

    const VpnFrame rejected = exampleFrame(1, "wrong-peer");
    const std::vector<std::uint8_t> rejected_bytes =
        kryptalink::serializeFrame(rejected);
    static_cast<void>(unrelated_sender.send(
        rejected_bytes.data(), rejected_bytes.size()));

    const VpnFrame expected = exampleFrame(2, "configured-peer");
    const std::vector<std::uint8_t> expected_bytes =
        kryptalink::serializeFrame(expected);
    static_cast<void>(designated_peer.send(
        expected_bytes.data(), expected_bytes.size()));

    const kryptalink::TransportEvent event = receiver.receiveOnce();
    require(event.kind == TransportEventKind::Frame,
            "configured peer datagram must be accepted");
    require(event.frame == expected,
            "datagrams from unrelated senders must not reach dispatch");
}
} // namespace

int main()
{
    try
    {
        test_peer_must_be_configured();
        test_two_transports_exchange_a_frame();
        test_receive_timeout_is_a_normal_event();
        test_transport_requires_a_positive_poll_interval();
        test_malformed_and_oversized_datagrams_are_classified();
        test_run_reports_bad_input_then_dispatches_valid_frame();
        test_pre_requested_stop_avoids_receive_blocking();
        test_connected_transport_filters_other_senders();
    }
    catch (const std::exception &error)
    {
        std::cerr << "Test failure: " << error.what() << '\n';
        return 1;
    }

    std::cout << "All KryptaLink UDP transport tests passed.\n";
    return 0;
}
