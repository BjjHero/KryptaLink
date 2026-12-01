#include "ipv4_packet.hpp"
#include "packet_device.hpp"
#include "tunnel_runtime.hpp"
#include "udp_socket.hpp"
#include "udp_transport.hpp"
#include "unique_fd.hpp"
#include "vpn_frame.hpp"

#ifdef KRYPTALINK_ENABLE_DATA_PLANE
#include "encrypted_data.hpp"
#endif

#include <arpa/inet.h>
#include <sys/socket.h>

#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <iostream>
#include <span>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace
{
using kryptalink::Ipv4ValidationError;
using kryptalink::MessageType;
using kryptalink::TunnelDiagnostic;
using kryptalink::TunnelDropReason;
using kryptalink::TunnelRuntime;
using kryptalink::TunnelStats;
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

class FakePacketDevice final : public PacketDevice
{
public:
    FakePacketDevice()
    {
        int descriptors[2]{};
        if (::socketpair(AF_UNIX, SOCK_DGRAM, 0, descriptors) < 0)
        {
            throw std::system_error(
                errno,
                std::generic_category(),
                "failed to create fake packet device");
        }

        m_device.reset(descriptors[0]);
        m_peer.reset(descriptors[1]);
    }

    [[nodiscard]] int fd() const noexcept override
    {
        return m_device.get();
    }

    [[nodiscard]] std::size_t readPacket(
        std::span<std::uint8_t> buffer) override
    {
        const ssize_t received = ::recv(
            m_device.get(), buffer.data(), buffer.size(), MSG_TRUNC);

        if (received < 0)
        {
            throw std::system_error(
                errno,
                std::generic_category(),
                "failed to read fake packet");
        }

        const std::size_t packet_size = static_cast<std::size_t>(received);
        if (packet_size > buffer.size())
        {
            throw std::runtime_error("fake packet exceeded receive buffer");
        }

        return packet_size;
    }

    void writePacket(std::span<const std::uint8_t> packet) override
    {
        sendComplete(m_device.get(), packet, "failed to write fake packet");
    }

    void inject(std::span<const std::uint8_t> packet)
    {
        sendComplete(m_peer.get(), packet, "failed to inject fake packet");
    }

    [[nodiscard]] std::vector<std::uint8_t> extract()
    {
        std::array<std::uint8_t, 65'535> buffer{};
        const ssize_t received =
            ::recv(m_peer.get(), buffer.data(), buffer.size(), 0);

        if (received < 0)
        {
            throw std::system_error(
                errno,
                std::generic_category(),
                "failed to extract fake packet");
        }

        return std::vector<std::uint8_t>(
            buffer.begin(),
            buffer.begin() + received);
    }

private:
    static void sendComplete(
        int descriptor,
        std::span<const std::uint8_t> packet,
        const char *message)
    {
        const ssize_t sent =
            ::send(descriptor, packet.data(), packet.size(), 0);

        if (sent < 0)
        {
            throw std::system_error(errno, std::generic_category(), message);
        }

        if (static_cast<std::size_t>(sent) != packet.size())
        {
            throw std::runtime_error("fake packet write was partial");
        }
    }

    UniqueFd m_device;
    UniqueFd m_peer;
};

class ClosedPacketDevice final : public PacketDevice
{
public:
    [[nodiscard]] int fd() const noexcept override
    {
        return -1;
    }

    [[nodiscard]] std::size_t readPacket(
        std::span<std::uint8_t>) override
    {
        throw std::logic_error("closed packet device cannot read");
    }

    void writePacket(std::span<const std::uint8_t>) override
    {
        throw std::logic_error("closed packet device cannot write");
    }
};

[[nodiscard]] std::uint16_t endpointPort(const UdpEndpoint &endpoint)
{
    return ntohs(endpoint.address.sin_port);
}

void connectTransports(UdpTransport &first, UdpTransport &second)
{
    first.connectPeer("127.0.0.1", endpointPort(second.localEndpoint()));
    second.connectPeer("127.0.0.1", endpointPort(first.localEndpoint()));
    first.setReceiveTimeout(std::chrono::seconds(1));
    second.setReceiveTimeout(std::chrono::seconds(1));
}

void connectRawPeer(UdpTransport &transport, UdpSocket &peer)
{
    peer.bind(0);
    transport.connectPeer("127.0.0.1", endpointPort(peer.localEndpoint()));
    peer.connect("127.0.0.1", endpointPort(transport.localEndpoint()));
    transport.setReceiveTimeout(std::chrono::seconds(1));
}

[[nodiscard]] std::vector<std::uint8_t> makeIpv4Packet(
    std::size_t packet_size = 20,
    std::uint8_t marker = 0)
{
    require(packet_size >= 20 && packet_size <= 65'535,
            "test IPv4 packet size must be representable");

    std::vector<std::uint8_t> packet(packet_size, marker);
    packet[0] = 0x45;
    packet[2] = static_cast<std::uint8_t>((packet_size >> 8U) & 0xffU);
    packet[3] = static_cast<std::uint8_t>(packet_size & 0xffU);
    packet[8] = 64;
    packet[9] = 1;
    packet[12] = 10;
    packet[15] = 1;
    packet[16] = 10;
    packet[19] = 2;
    return packet;
}

[[nodiscard]] VpnFrame dataFrame(
    std::uint64_t session_id,
    std::vector<std::uint8_t> packet,
    std::uint64_t sequence = 1)
{
    VpnFrame frame;
    frame.message_type = MessageType::Data;
    frame.session_id = session_id;
    frame.sequence = sequence;
    frame.payload = std::move(packet);
    return frame;
}

void test_ipv4_validation()
{
    require(!kryptalink::validateIpv4Packet(makeIpv4Packet()),
            "a minimal IPv4 packet must validate");

    auto packet = makeIpv4Packet();
    packet.resize(19);
    require(kryptalink::validateIpv4Packet(packet) ==
                Ipv4ValidationError::TooShort,
            "short IPv4 packet must be rejected");

    packet = makeIpv4Packet();
    packet[0] = 0x65;
    require(kryptalink::validateIpv4Packet(packet) ==
                Ipv4ValidationError::UnsupportedVersion,
            "non-IPv4 packet must be rejected");

    packet = makeIpv4Packet();
    packet[0] = 0x44;
    require(kryptalink::validateIpv4Packet(packet) ==
                Ipv4ValidationError::InvalidHeaderLength,
            "short IPv4 header length must be rejected");

    packet = makeIpv4Packet();
    packet[0] = 0x46;
    require(kryptalink::validateIpv4Packet(packet) ==
                Ipv4ValidationError::InvalidHeaderLength,
            "header length beyond packet must be rejected");

    packet = makeIpv4Packet();
    packet[3] = 19;
    require(kryptalink::validateIpv4Packet(packet) ==
                Ipv4ValidationError::InvalidTotalLength,
            "invalid IPv4 total length must be rejected");

    packet = makeIpv4Packet(24);
    packet[0] = 0x46;
    require(!kryptalink::validateIpv4Packet(packet),
            "IPv4 packet with a complete options header must validate");
}

void test_tunnel_constructor_validates_dependencies()
{
    FakePacketDevice packet_device;
    UdpTransport unconfigured_transport(0);

    requireThrows<std::invalid_argument>(
        [&packet_device, &unconfigured_transport] {
            TunnelRuntime runtime(packet_device, unconfigured_transport, 1);
        },
        "tunnel must require a configured peer");

    UdpTransport first(0);
    UdpTransport second(0);
    connectTransports(first, second);

    requireThrows<std::invalid_argument>(
        [&packet_device, &first] {
            TunnelRuntime runtime(packet_device, first, 0);
        },
        "tunnel must reject session zero");

    ClosedPacketDevice closed_device;
    requireThrows<std::invalid_argument>(
        [&closed_device, &first] {
            TunnelRuntime runtime(closed_device, first, 1);
        },
        "tunnel must require an open packet device");
}

void test_tun_packets_become_ordered_data_frames()
{
    constexpr std::uint64_t session_id = 77;
    FakePacketDevice packet_device;
    UdpTransport local(0);
    UdpTransport remote(0);
    connectTransports(local, remote);
    TunnelRuntime runtime(packet_device, local, session_id);

    const std::vector<std::uint8_t> first_packet = makeIpv4Packet(28, 0xa1);
    const std::vector<std::uint8_t> second_packet = makeIpv4Packet(32, 0xb2);
    packet_device.inject(first_packet);
    packet_device.inject(second_packet);

    runtime.run({}, [&runtime] { return runtime.stats().frames_sent == 2; });

    const kryptalink::TransportEvent first_event = remote.receiveOnce();
    const kryptalink::TransportEvent second_event = remote.receiveOnce();

    require(first_event.kind == kryptalink::TransportEventKind::Frame &&
                first_event.frame.has_value(),
            "first outbound tunnel datagram must be a frame");
    require(second_event.kind == kryptalink::TransportEventKind::Frame &&
                second_event.frame.has_value(),
            "second outbound tunnel datagram must be a frame");
    require(first_event.frame->session_id == session_id,
            "outbound frame must carry the tunnel session");
    require(first_event.frame->sequence == 1,
            "first outbound frame sequence must be one");
    require(first_event.frame->payload == first_packet,
            "first outbound frame must preserve the TUN packet");
    require(second_event.frame->sequence == 2,
            "outbound frame sequence must increase");
    require(second_event.frame->payload == second_packet,
            "second outbound frame must preserve the TUN packet");

    const TunnelStats stats = runtime.stats();
    require(stats.tun_packets_read == 2 && stats.frames_sent == 2,
            "outbound tunnel statistics must count both packets");
}

void test_peer_data_frame_is_written_to_packet_device()
{
    constexpr std::uint64_t session_id = 88;
    FakePacketDevice packet_device;
    UdpTransport local(0);
    UdpTransport remote(0);
    connectTransports(local, remote);
    TunnelRuntime runtime(packet_device, local, session_id);

    const std::vector<std::uint8_t> expected = makeIpv4Packet(36, 0xc3);
    static_cast<void>(remote.sendFrame(dataFrame(session_id, expected)));

    runtime.run(
        {}, [&runtime] { return runtime.stats().tun_packets_written == 1; });

    require(packet_device.extract() == expected,
            "inbound peer frame must preserve the IP packet");
    require(runtime.stats().frames_received == 1,
            "inbound tunnel statistics must count the frame");
}

void test_invalid_tun_packets_are_dropped()
{
    FakePacketDevice packet_device;
    UdpTransport local(0);
    UdpTransport remote(0);
    connectTransports(local, remote);
    TunnelRuntime runtime(packet_device, local, 99);

    const std::array<std::uint8_t, 3> invalid{1, 2, 3};
    packet_device.inject(invalid);
    packet_device.inject(makeIpv4Packet(kryptalink::kMaxFramePayloadSize + 1));

    std::vector<TunnelDropReason> reasons;
    runtime.run(
        [&reasons](const TunnelDiagnostic &diagnostic) {
            reasons.push_back(diagnostic.reason);
        },
        [&runtime] { return runtime.stats().dropped_tun_packets == 2; });

    require(reasons.size() == 2,
            "each invalid TUN packet must produce one diagnostic");
    require(reasons[0] == TunnelDropReason::InvalidTunPacket,
            "malformed TUN packet must be classified");
    require(reasons[1] == TunnelDropReason::OversizedTunPacket,
            "oversized TUN packet must be classified");
    require(runtime.stats().frames_sent == 0,
            "invalid TUN packets must not reach UDP");
}

void test_invalid_peer_frames_are_dropped()
{
    constexpr std::uint64_t session_id = 100;
    FakePacketDevice packet_device;
    UdpTransport local(0);
    UdpTransport remote(0);
    connectTransports(local, remote);
    TunnelRuntime runtime(packet_device, local, session_id);

    VpnFrame wrong_type;
    wrong_type.message_type = MessageType::Keepalive;
    wrong_type.session_id = session_id;
    static_cast<void>(remote.sendFrame(wrong_type));

    static_cast<void>(remote.sendFrame(
        dataFrame(session_id + 1, makeIpv4Packet())));

    static_cast<void>(remote.sendFrame(
        dataFrame(session_id, std::vector<std::uint8_t>{1, 2, 3}, 3)));

    std::vector<TunnelDropReason> reasons;
    runtime.run(
        [&reasons](const TunnelDiagnostic &diagnostic) {
            reasons.push_back(diagnostic.reason);
        },
        [&runtime] { return runtime.stats().dropped_peer_frames == 3; });

    require(reasons.size() == 3,
            "each invalid peer frame must produce one diagnostic");
    require(reasons[0] == TunnelDropReason::UnexpectedMessageType,
            "non-data peer frame must be classified");
    require(reasons[1] == TunnelDropReason::SessionMismatch,
            "wrong peer session must be classified");
    require(reasons[2] == TunnelDropReason::InvalidPeerPacket,
            "invalid peer IPv4 packet must be classified");
    require(runtime.stats().tun_packets_written == 0,
            "invalid peer frames must not reach the packet device");
}

void test_transport_rejections_become_tunnel_diagnostics()
{
    FakePacketDevice packet_device;
    UdpTransport local(0);
    UdpSocket peer;
    connectRawPeer(local, peer);
    TunnelRuntime runtime(packet_device, local, 102);

    const std::array<std::uint8_t, 1> malformed{0};
    static_cast<void>(peer.send(malformed.data(), malformed.size()));

    const std::vector<std::uint8_t> oversized(kryptalink::kMaxFrameSize + 1);
    static_cast<void>(peer.send(oversized.data(), oversized.size()));

    std::vector<TunnelDropReason> reasons;
    runtime.run(
        [&reasons](const TunnelDiagnostic &diagnostic) {
            reasons.push_back(diagnostic.reason);
        },
        [&runtime] { return runtime.stats().dropped_peer_frames == 2; });

    require(reasons.size() == 2,
            "each transport rejection must produce a tunnel diagnostic");
    require(reasons[0] == TunnelDropReason::MalformedPeerFrame,
            "malformed transport frame must keep its tunnel classification");
    require(reasons[1] == TunnelDropReason::OversizedPeerDatagram,
            "oversized transport datagram must keep its tunnel classification");
}

#ifdef KRYPTALINK_ENABLE_DATA_PLANE
void test_protected_tunnel_forwards_only_authenticated_packets()
{
    constexpr std::uint64_t session_id = 108;
    kryptalink::SessionKeys local_keys;
    kryptalink::SessionKeys remote_keys;
    local_keys.send.bytes.fill(1);
    local_keys.receive.bytes.fill(2);
    remote_keys.send.bytes.fill(2);
    remote_keys.receive.bytes.fill(1);
    kryptalink::EncryptedData protection(session_id, std::move(local_keys));
    kryptalink::EncryptedData peer(session_id, std::move(remote_keys));
    FakePacketDevice packet_device;
    UdpTransport local(0);
    UdpTransport remote(0);
    connectTransports(local, remote);
    TunnelRuntime runtime(packet_device, local, session_id, &protection);

    const auto packet = makeIpv4Packet(64, 0xaf);
    packet_device.inject(makeIpv4Packet(kryptalink::kMaxEncryptedPlaintext + 1));
    packet_device.inject(packet);
    runtime.run({}, [&runtime] { return runtime.stats().frames_sent == 1; });
    const auto outbound = remote.receiveOnce(true);
    require(outbound.frame && outbound.frame->message_type == MessageType::EncryptedData,
            "protected TUN packet must produce an encrypted data frame");
    require(peer.open(outbound.wire) == packet, "peer did not recover the outbound packet");

    const auto inbound = peer.seal(packet);
    auto tampered = inbound;
    tampered.back() ^= 1;
    static_cast<void>(remote.sendFrame(dataFrame(session_id, packet)));
    static_cast<void>(remote.sendDatagram(tampered));
    static_cast<void>(remote.sendDatagram(inbound));
    static_cast<void>(remote.sendDatagram(inbound));
    runtime.run({}, [&runtime] { return runtime.stats().frames_received == 4; });
    const auto stats = runtime.stats();
    require(stats.tun_packets_written == 1 && packet_device.extract() == packet,
            "only the authenticated original should reach TUN");
    require(stats.dropped_peer_frames == 3,
            "cleartext, tampered, and replayed packets must be dropped");
    require(stats.dropped_tun_packets == 1, "encrypted MTU must be enforced");
}
#endif

void test_pre_requested_stop_returns_without_polling()
{
    FakePacketDevice packet_device;
    UdpTransport local(0);
    UdpTransport remote(0);
    connectTransports(local, remote);
    TunnelRuntime runtime(packet_device, local, 101);
    runtime.requestStop();

    runtime.run();

    const TunnelStats stats = runtime.stats();
    require(stats.tun_packets_read == 0 && stats.frames_received == 0,
            "pre-requested tunnel stop must return without forwarding");
}
} // namespace

int main()
{
    try
    {
        test_ipv4_validation();
        test_tunnel_constructor_validates_dependencies();
        test_tun_packets_become_ordered_data_frames();
        test_peer_data_frame_is_written_to_packet_device();
        test_invalid_tun_packets_are_dropped();
        test_invalid_peer_frames_are_dropped();
        test_transport_rejections_become_tunnel_diagnostics();
#ifdef KRYPTALINK_ENABLE_DATA_PLANE
        test_protected_tunnel_forwards_only_authenticated_packets();
#endif
        test_pre_requested_stop_returns_without_polling();
    }
    catch (const std::exception &error)
    {
        std::cerr << "Test failure: " << error.what() << '\n';
        return 1;
    }

    std::cout << "All KryptaLink tunnel runtime tests passed.\n";
    return 0;
}
