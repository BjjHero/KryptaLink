#include "tunnel_runtime.hpp"

#include "ipv4_packet.hpp"
#include "vpn_frame.hpp"

#include <poll.h>

#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>

namespace kryptalink
{
namespace
{
constexpr int kPollIntervalMilliseconds = 100;
constexpr std::size_t kMaximumIpv4PacketSize = 65'535;

[[nodiscard]] bool hasPollFailure(short events) noexcept
{
    return (events & (POLLERR | POLLHUP | POLLNVAL)) != 0;
}
} // namespace

TunnelRuntime::TunnelRuntime(
    PacketDevice &packet_device,
    UdpTransport &transport,
    std::uint64_t session_id,
    TunnelProtection *protection)
    : m_packet_device(packet_device),
      m_transport(transport),
      m_session_id(session_id),
      m_protection(protection)
{
    if (m_packet_device.fd() < 0)
    {
        throw std::invalid_argument("tunnel packet device is not open");
    }

    if (!m_transport.hasPeer())
    {
        throw std::invalid_argument("tunnel transport peer is not configured");
    }

    if (m_session_id == 0)
    {
        throw std::invalid_argument("tunnel session ID cannot be zero");
    }
}

void TunnelRuntime::run(
    const DiagnosticHandler &diagnostic_handler,
    const StopPredicate &stop_predicate)
{
    std::array<pollfd, 2> descriptors{
        pollfd{m_packet_device.fd(), POLLIN, 0},
        pollfd{m_transport.fd(), POLLIN, 0},
    };

    while (!stopRequested() &&
           (!stop_predicate || !stop_predicate()))
    {
        const int ready = ::poll(
            descriptors.data(),
            descriptors.size(),
            kPollIntervalMilliseconds);

        if (ready < 0)
        {
            if (errno == EINTR)
            {
                m_poll_interruptions.fetch_add(1, std::memory_order_relaxed);
                continue;
            }

            throw std::system_error(
                errno,
                std::generic_category(),
                "failed to poll tunnel descriptors");
        }

        if (ready == 0)
        {
            continue;
        }
        if (stopRequested() || (stop_predicate && stop_predicate())) break;

        if (hasPollFailure(descriptors[0].revents) ||
            hasPollFailure(descriptors[1].revents))
        {
            throw std::runtime_error("tunnel descriptor reported a poll failure");
        }

        if ((descriptors[0].revents & POLLIN) != 0)
        {
            try
            {
                forwardTunPacket(diagnostic_handler);
            }
            catch (const std::system_error &error)
            {
                if (error.code().value() != EINTR)
                {
                    throw;
                }

                m_poll_interruptions.fetch_add(1, std::memory_order_relaxed);
            }
        }

        if ((descriptors[1].revents & POLLIN) != 0)
        {
            if (stopRequested() || (stop_predicate && stop_predicate())) break;
            try
            {
                receivePeerFrame(diagnostic_handler);
            }
            catch (const std::system_error &error)
            {
                if (error.code().value() != EINTR)
                {
                    throw;
                }

                m_poll_interruptions.fetch_add(1, std::memory_order_relaxed);
            }
        }
    }
}

void TunnelRuntime::requestStop() noexcept
{
    m_stop_requested.store(true, std::memory_order_relaxed);
}

bool TunnelRuntime::stopRequested() const noexcept
{
    return m_stop_requested.load(std::memory_order_relaxed);
}

TunnelStats TunnelRuntime::stats() const noexcept
{
    return TunnelStats{
        .tun_packets_read = m_tun_packets_read.load(std::memory_order_relaxed),
        .frames_sent = m_frames_sent.load(std::memory_order_relaxed),
        .frames_received =
            m_frames_received.load(std::memory_order_relaxed),
        .tun_packets_written =
            m_tun_packets_written.load(std::memory_order_relaxed),
        .dropped_tun_packets =
            m_dropped_tun_packets.load(std::memory_order_relaxed),
        .dropped_peer_frames =
            m_dropped_peer_frames.load(std::memory_order_relaxed),
        .poll_interruptions =
            m_poll_interruptions.load(std::memory_order_relaxed),
    };
}

void TunnelRuntime::forwardTunPacket(
    const DiagnosticHandler &diagnostic_handler)
{
    std::array<std::uint8_t, kMaximumIpv4PacketSize> buffer{};
    const std::size_t packet_size = m_packet_device.readPacket(buffer);
    m_tun_packets_read.fetch_add(1, std::memory_order_relaxed);

    const auto limit = m_protection ? m_protection->plaintextLimit() : kMaxFramePayloadSize;
    if (packet_size > limit)
    {
        reportDrop(
            TunnelDropReason::OversizedTunPacket,
            "TUN packet exceeds the tunnel payload limit",
            true,
            diagnostic_handler);
        return;
    }

    const std::span<const std::uint8_t> packet(buffer.data(), packet_size);
    const std::optional<Ipv4ValidationError> validation =
        validateIpv4Packet(packet);

    if (validation)
    {
        reportDrop(
            TunnelDropReason::InvalidTunPacket,
            std::string("invalid IPv4 packet from TUN: ") +
                ipv4ValidationErrorName(*validation),
            true,
            diagnostic_handler);
        return;
    }

    if (m_protection)
    {
        static_cast<void>(m_transport.sendDatagram(m_protection->seal(packet)));
        m_frames_sent.fetch_add(1, std::memory_order_relaxed);
        return;
    }

    if (m_next_sequence == std::numeric_limits<std::uint64_t>::max())
    {
        throw std::overflow_error("cleartext tunnel sequence exhausted");
    }

    VpnFrame frame;
    frame.message_type = MessageType::Data;
    frame.session_id = m_session_id;
    frame.sequence = m_next_sequence++;
    frame.payload.assign(packet.begin(), packet.end());

    static_cast<void>(m_transport.sendFrame(frame));
    m_frames_sent.fetch_add(1, std::memory_order_relaxed);
}

void TunnelRuntime::receivePeerFrame(
    const DiagnosticHandler &diagnostic_handler)
{
    const TransportEvent event = m_transport.receiveOnce(m_protection != nullptr);

    if (event.kind == TransportEventKind::MalformedFrame)
    {
        reportDrop(
            TunnelDropReason::MalformedPeerFrame,
            event.detail,
            false,
            diagnostic_handler);
        return;
    }

    if (event.kind == TransportEventKind::OversizedDatagram)
    {
        reportDrop(
            TunnelDropReason::OversizedPeerDatagram,
            event.detail,
            false,
            diagnostic_handler);
        return;
    }

    if (event.kind != TransportEventKind::Frame)
    {
        return;
    }

    m_frames_received.fetch_add(1, std::memory_order_relaxed);
    if (m_protection)
    {
        const auto packet = m_protection->open(event.wire);
        if (!packet)
        {
            reportDrop(TunnelDropReason::RejectedProtectedPacket,
                       "protected packet rejected by authentication or replay checks",
                       false, diagnostic_handler);
            return;
        }
        deliverPeerPacket(*packet, diagnostic_handler);
        return;
    }

    const VpnFrame &frame = *event.frame;

    if (frame.message_type != MessageType::Data)
    {
        reportDrop(
            TunnelDropReason::UnexpectedMessageType,
            "cleartext tunnel accepts only data frames",
            false,
            diagnostic_handler);
        return;
    }

    if (frame.session_id != m_session_id)
    {
        reportDrop(
            TunnelDropReason::SessionMismatch,
            "peer frame session ID does not match this tunnel",
            false,
            diagnostic_handler);
        return;
    }

    deliverPeerPacket(frame.payload, diagnostic_handler);
}

void TunnelRuntime::deliverPeerPacket(std::span<const std::uint8_t> packet,
                                      const DiagnosticHandler &diagnostic_handler)
{
    const std::optional<Ipv4ValidationError> validation = validateIpv4Packet(packet);

    if (validation)
    {
        reportDrop(
            TunnelDropReason::InvalidPeerPacket,
            std::string("invalid IPv4 packet from peer: ") +
                ipv4ValidationErrorName(*validation),
            false,
            diagnostic_handler);
        return;
    }

    m_packet_device.writePacket(packet);
    m_tun_packets_written.fetch_add(1, std::memory_order_relaxed);
}

void TunnelRuntime::reportDrop(
    TunnelDropReason reason,
    const std::string &detail,
    bool from_tun,
    const DiagnosticHandler &diagnostic_handler)
{
    if (from_tun)
    {
        m_dropped_tun_packets.fetch_add(1, std::memory_order_relaxed);
    }
    else
    {
        m_dropped_peer_frames.fetch_add(1, std::memory_order_relaxed);
    }

    if (diagnostic_handler)
    {
        diagnostic_handler(TunnelDiagnostic{.reason = reason, .detail = detail});
    }
}

const char *tunnelDropReasonName(TunnelDropReason reason) noexcept
{
    switch (reason)
    {
    case TunnelDropReason::OversizedTunPacket:
        return "oversized-tun-packet";
    case TunnelDropReason::InvalidTunPacket:
        return "invalid-tun-packet";
    case TunnelDropReason::MalformedPeerFrame:
        return "malformed-peer-frame";
    case TunnelDropReason::OversizedPeerDatagram:
        return "oversized-peer-datagram";
    case TunnelDropReason::UnexpectedMessageType:
        return "unexpected-message-type";
    case TunnelDropReason::SessionMismatch:
        return "session-mismatch";
    case TunnelDropReason::InvalidPeerPacket:
        return "invalid-peer-packet";
    case TunnelDropReason::RejectedProtectedPacket:
        return "rejected-protected-packet";
    }

    return "unknown";
}
} // namespace kryptalink
