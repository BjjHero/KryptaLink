#pragma once

#include "udp_endpoint.hpp"
#include "udp_socket.hpp"
#include "vpn_frame.hpp"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace kryptalink
{
enum class TransportEventKind
{
    Frame,
    Timeout,
    Interrupted,
    MalformedFrame,
    OversizedDatagram,
};

struct TransportEvent
{
    TransportEventKind kind{TransportEventKind::Timeout};
    std::optional<VpnFrame> frame;
    std::optional<FrameErrorCode> frame_error;
    std::size_t datagram_size{0};
    std::string detail;
    std::vector<std::uint8_t> wire;
};

struct TransportStats
{
    std::uint64_t sent_frames{0};
    std::uint64_t received_frames{0};
    std::uint64_t malformed_frames{0};
    std::uint64_t oversized_datagrams{0};
    std::uint64_t receive_timeouts{0};
    std::uint64_t interrupted_receives{0};
};

/**
 * @brief Connected, single-peer UDP transport for KryptaLink frames.
 *
 * A connected UDP socket accepts datagrams only from its configured peer. The
 * class detects truncation before parsing, converts expected receive conditions
 * into events, and keeps lightweight counters for diagnostics.
 */
class UdpTransport
{
public:
    using FrameHandler = std::function<void(const VpnFrame &)>;
    using DiagnosticHandler = std::function<void(const TransportEvent &)>;
    using StopPredicate = std::function<bool()>;

    explicit UdpTransport(std::uint16_t local_port,
                          const std::string &local_address = "0.0.0.0");

    UdpTransport(const UdpTransport &) = delete;
    UdpTransport &operator=(const UdpTransport &) = delete;

    /**
     * @brief Connect to one numeric IPv4 peer and nonzero UDP port.
     *
     * @throws std::invalid_argument for port zero or an invalid IPv4 address.
     * @throws std::system_error if the operating system rejects the connection.
     */
    void connectPeer(const std::string &address, std::uint16_t port);

    /**
     * @brief Set the positive polling interval used by receive and run.
     *
     * @throws std::invalid_argument if timeout is zero or negative because an
     * unbounded receive would prevent graceful stop requests from taking effect.
     */
    void setReceiveTimeout(std::chrono::milliseconds timeout);

    [[nodiscard]] UdpEndpoint localEndpoint() const;
    [[nodiscard]] int fd() const noexcept;
    [[nodiscard]] bool hasPeer() const noexcept;

    [[nodiscard]] std::size_t sendFrame(const VpnFrame &frame);
    [[nodiscard]] std::size_t sendDatagram(std::span<const std::uint8_t> datagram);
    [[nodiscard]] TransportEvent receiveOnce(bool keep_wire = false);

    /**
     * @brief Dispatch frames until requestStop() or stop_predicate asks to stop.
     *
     * Timeouts and interrupted system calls are treated as normal polling
     * events. Malformed and oversized datagrams are sent to diagnostic_handler
     * when one is provided; they never reach frame_handler.
     */
    void run(
        const FrameHandler &frame_handler,
        const DiagnosticHandler &diagnostic_handler = {},
        const StopPredicate &stop_predicate = {});

    void requestStop() noexcept;
    [[nodiscard]] bool stopRequested() const noexcept;
    [[nodiscard]] TransportStats stats() const noexcept;

private:
    void requirePeer() const;

    UdpSocket m_socket;
    bool m_has_peer{false};
    std::atomic_bool m_stop_requested{false};
    std::atomic_uint64_t m_sent_frames{0};
    std::atomic_uint64_t m_received_frames{0};
    std::atomic_uint64_t m_malformed_frames{0};
    std::atomic_uint64_t m_oversized_datagrams{0};
    std::atomic_uint64_t m_receive_timeouts{0};
    std::atomic_uint64_t m_interrupted_receives{0};
};

[[nodiscard]] const char *transportEventName(TransportEventKind kind) noexcept;
} // namespace kryptalink
