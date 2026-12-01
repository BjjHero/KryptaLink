#include "udp_transport.hpp"

#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <system_error>
#include <utility>
#include <vector>

namespace kryptalink
{
namespace
{
constexpr auto kDefaultReceivePollInterval = std::chrono::milliseconds(100);

[[nodiscard]] bool isReceiveTimeout(const std::error_code &error) noexcept
{
    return error.value() == EAGAIN || error.value() == EWOULDBLOCK;
}
} // namespace

UdpTransport::UdpTransport(std::uint16_t local_port, const std::string &local_address)
{
    m_socket.bind(local_port, local_address);
    m_socket.setReceiveTimeout(kDefaultReceivePollInterval);
}

void UdpTransport::connectPeer(const std::string &address, std::uint16_t port)
{
    if (port == 0)
    {
        throw std::invalid_argument("UDP transport peer port cannot be zero");
    }

    m_socket.connect(address, port);
    m_has_peer = true;
}

void UdpTransport::setReceiveTimeout(std::chrono::milliseconds timeout)
{
    if (timeout.count() <= 0)
    {
        throw std::invalid_argument(
            "UDP transport receive timeout must be positive");
    }

    m_socket.setReceiveTimeout(timeout);
}

UdpEndpoint UdpTransport::localEndpoint() const
{
    return m_socket.localEndpoint();
}

int UdpTransport::fd() const noexcept
{
    return m_socket.fd();
}

bool UdpTransport::hasPeer() const noexcept
{
    return m_has_peer;
}

std::size_t UdpTransport::sendFrame(const VpnFrame &frame)
{
    requirePeer();
    const std::vector<std::uint8_t> datagram = serializeFrame(frame);
    return sendDatagram(datagram);
}

std::size_t UdpTransport::sendDatagram(std::span<const std::uint8_t> datagram)
{
    requirePeer();
    if (datagram.size() < kFrameHeaderSize || datagram.size() > kMaxFrameSize)
    {
        throw std::invalid_argument("UDP datagram is outside the KryptaLink frame limits");
    }
    const std::size_t sent = m_socket.send(datagram.data(), datagram.size());

    if (sent != datagram.size())
    {
        throw std::runtime_error("UDP socket sent a partial KryptaLink frame");
    }

    m_sent_frames.fetch_add(1, std::memory_order_relaxed);
    return sent;
}

TransportEvent UdpTransport::receiveOnce(bool keep_wire)
{
    requirePeer();

    std::array<std::uint8_t, kMaxFrameSize> buffer{};
    DatagramRead read;

    try
    {
        read = m_socket.receive(buffer.data(), buffer.size());
    }
    catch (const std::system_error &error)
    {
        if (isReceiveTimeout(error.code()))
        {
            m_receive_timeouts.fetch_add(1, std::memory_order_relaxed);
            TransportEvent event;
            event.kind = TransportEventKind::Timeout;
            return event;
        }

        if (error.code().value() == EINTR)
        {
            m_interrupted_receives.fetch_add(1, std::memory_order_relaxed);
            TransportEvent event;
            event.kind = TransportEventKind::Interrupted;
            return event;
        }

        throw;
    }

    if (read.truncated || read.datagram_size > buffer.size())
    {
        m_oversized_datagrams.fetch_add(1, std::memory_order_relaxed);
        TransportEvent event;
        event.kind = TransportEventKind::OversizedDatagram;
        event.datagram_size = read.datagram_size;
        event.detail = "UDP datagram exceeds the KryptaLink frame limit";
        return event;
    }

    try
    {
        VpnFrame frame = parseFrame(std::span<const std::uint8_t>(
            buffer.data(), read.datagram_size));
        m_received_frames.fetch_add(1, std::memory_order_relaxed);
        TransportEvent event;
        event.kind = TransportEventKind::Frame;
        event.frame = std::move(frame);
        event.datagram_size = read.datagram_size;
        if (keep_wire)
        {
            const auto wire = std::span(buffer).first(read.datagram_size);
            event.wire.assign(wire.begin(), wire.end());
        }
        return event;
    }
    catch (const FrameError &error)
    {
        m_malformed_frames.fetch_add(1, std::memory_order_relaxed);
        TransportEvent event;
        event.kind = TransportEventKind::MalformedFrame;
        event.frame_error = error.code();
        event.datagram_size = read.datagram_size;
        event.detail = error.what();
        return event;
    }
}

void UdpTransport::run(
    const FrameHandler &frame_handler,
    const DiagnosticHandler &diagnostic_handler,
    const StopPredicate &stop_predicate)
{
    requirePeer();

    if (!frame_handler)
    {
        throw std::invalid_argument("UDP transport requires a frame handler");
    }

    while (!stopRequested() &&
           (!stop_predicate || !stop_predicate()))
    {
        const TransportEvent event = receiveOnce();

        if (event.kind == TransportEventKind::Frame)
        {
            frame_handler(*event.frame);
            continue;
        }

        if ((event.kind == TransportEventKind::MalformedFrame ||
             event.kind == TransportEventKind::OversizedDatagram) &&
            diagnostic_handler)
        {
            diagnostic_handler(event);
        }
    }
}

void UdpTransport::requestStop() noexcept
{
    m_stop_requested.store(true, std::memory_order_relaxed);
}

bool UdpTransport::stopRequested() const noexcept
{
    return m_stop_requested.load(std::memory_order_relaxed);
}

TransportStats UdpTransport::stats() const noexcept
{
    return TransportStats{
        .sent_frames = m_sent_frames.load(std::memory_order_relaxed),
        .received_frames = m_received_frames.load(std::memory_order_relaxed),
        .malformed_frames = m_malformed_frames.load(std::memory_order_relaxed),
        .oversized_datagrams =
            m_oversized_datagrams.load(std::memory_order_relaxed),
        .receive_timeouts = m_receive_timeouts.load(std::memory_order_relaxed),
        .interrupted_receives =
            m_interrupted_receives.load(std::memory_order_relaxed),
    };
}

void UdpTransport::requirePeer() const
{
    if (!m_has_peer)
    {
        throw std::logic_error("UDP transport peer is not configured");
    }
}

const char *transportEventName(TransportEventKind kind) noexcept
{
    switch (kind)
    {
    case TransportEventKind::Frame:
        return "frame";
    case TransportEventKind::Timeout:
        return "timeout";
    case TransportEventKind::Interrupted:
        return "interrupted";
    case TransportEventKind::MalformedFrame:
        return "malformed-frame";
    case TransportEventKind::OversizedDatagram:
        return "oversized-datagram";
    }

    return "unknown";
}
} // namespace kryptalink
