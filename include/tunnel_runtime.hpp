#pragma once

#include "packet_device.hpp"
#include "udp_transport.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace kryptalink
{
enum class TunnelDropReason
{
    OversizedTunPacket,
    InvalidTunPacket,
    MalformedPeerFrame,
    OversizedPeerDatagram,
    UnexpectedMessageType,
    SessionMismatch,
    InvalidPeerPacket,
    RejectedProtectedPacket,
};

struct TunnelDiagnostic
{
    TunnelDropReason reason{TunnelDropReason::InvalidPeerPacket};
    std::string detail;
};

struct TunnelStats
{
    std::uint64_t tun_packets_read{0};
    std::uint64_t frames_sent{0};
    std::uint64_t frames_received{0};
    std::uint64_t tun_packets_written{0};
    std::uint64_t dropped_tun_packets{0};
    std::uint64_t dropped_peer_frames{0};
    std::uint64_t poll_interruptions{0};
};

class TunnelProtection
{
public:
    virtual ~TunnelProtection() = default;
    [[nodiscard]] virtual std::size_t plaintextLimit() const noexcept = 0;
    [[nodiscard]] virtual std::vector<std::uint8_t> seal(std::span<const std::uint8_t>) = 0;
    [[nodiscard]] virtual std::optional<std::vector<std::uint8_t>>
    open(std::span<const std::uint8_t>) = 0;
};

class TunnelRuntime
{
public:
    using DiagnosticHandler = std::function<void(const TunnelDiagnostic &)>;
    using StopPredicate = std::function<bool()>;

    TunnelRuntime(
        PacketDevice &packet_device,
        UdpTransport &transport,
        std::uint64_t session_id,
        TunnelProtection *protection = nullptr);

    TunnelRuntime(const TunnelRuntime &) = delete;
    TunnelRuntime &operator=(const TunnelRuntime &) = delete;

    void run(
        const DiagnosticHandler &diagnostic_handler = {},
        const StopPredicate &stop_predicate = {});

    void requestStop() noexcept;
    [[nodiscard]] bool stopRequested() const noexcept;
    [[nodiscard]] TunnelStats stats() const noexcept;

private:
    void forwardTunPacket(const DiagnosticHandler &diagnostic_handler);
    void receivePeerFrame(const DiagnosticHandler &diagnostic_handler);
    void deliverPeerPacket(std::span<const std::uint8_t> packet,
                           const DiagnosticHandler &diagnostic_handler);
    void reportDrop(
        TunnelDropReason reason,
        const std::string &detail,
        bool from_tun,
        const DiagnosticHandler &diagnostic_handler);

    PacketDevice &m_packet_device;
    UdpTransport &m_transport;
    std::uint64_t m_session_id;
    TunnelProtection *m_protection;
    std::uint64_t m_next_sequence{1};
    std::atomic_bool m_stop_requested{false};
    std::atomic_uint64_t m_tun_packets_read{0};
    std::atomic_uint64_t m_frames_sent{0};
    std::atomic_uint64_t m_frames_received{0};
    std::atomic_uint64_t m_tun_packets_written{0};
    std::atomic_uint64_t m_dropped_tun_packets{0};
    std::atomic_uint64_t m_dropped_peer_frames{0};
    std::atomic_uint64_t m_poll_interruptions{0};
};

[[nodiscard]] const char *tunnelDropReasonName(
    TunnelDropReason reason) noexcept;
} // namespace kryptalink
