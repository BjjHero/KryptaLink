#pragma once

#include "udp_endpoint.hpp"
#include "unique_fd.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>

struct DatagramRead
{
    std::size_t datagram_size{0};
    bool truncated{false};
};

/**
 * @brief RAII wrapper around a Linux UDP socket.
 *
 * This class encapsulates the POSIX socket API and exposes a simple,
 * type-safe interface for sending and receiving UDP datagrams.
 *
 * KryptaLink uses this abstraction as the transport layer beneath the
 * VPN protocol.
 */
class UdpSocket
{
public:
    /**
     * @brief Creates a UDP socket.
     *
     * @throws std::runtime_error if socket creation fails.
     */
    UdpSocket();

    /**
     * @brief Releases the socket descriptor.
     */
    ~UdpSocket() = default;

    UdpSocket(const UdpSocket &) = delete;
    UdpSocket &operator=(const UdpSocket &) = delete;

    UdpSocket(UdpSocket &&) noexcept = default;
    UdpSocket &operator=(UdpSocket &&) noexcept = default;

    /**
     * @brief Bind the socket to a local UDP port.
     *
     * @param port Local port.
     * @throws std::system_error if the socket cannot be bound.
     */
    void bind(std::uint16_t port, const std::string &local_address = "0.0.0.0");

    /**
     * @brief Connect the socket to a remote endpoint.
     *
     * After connecting, send() and receive() may be used without
     * specifying a destination address.
     *
     * @throws std::invalid_argument if address is not a valid IPv4 address.
     * @throws std::system_error if the socket cannot be connected.
     */
    void connect(const std::string &address,
                 std::uint16_t port);

    /**
     * @brief Send a datagram.
     *
     * @throws std::system_error if the datagram cannot be sent.
     */
    [[nodiscard]] std::size_t send(const std::uint8_t *data,
                                   std::size_t length);

    /**
     * @brief Receive a datagram.
     *
     * @throws std::system_error on receive errors or timeout.
     */
    [[nodiscard]] DatagramRead receive(std::uint8_t *buffer,
                                       std::size_t length);

    /**
     * @brief Send a datagram to a remote endpoint.
     *
     * @throws std::system_error if the datagram cannot be sent.
     */
    [[nodiscard]] std::size_t sendTo(const std::uint8_t *data,
                                     std::size_t length,
                                     const UdpEndpoint &endpoint);

    /**
     * @brief Receive a datagram and retrieve the sender.
     *
     * @throws std::system_error on receive errors or timeout.
     */
    [[nodiscard]] DatagramRead receiveFrom(std::uint8_t *buffer,
                                           std::size_t length,
                                           UdpEndpoint &sender);

    /**
     * @brief Set the maximum time a receive call may block.
     *
     * A zero duration restores the operating system's blocking behavior.
     *
     * @throws std::invalid_argument if timeout is negative.
     * @throws std::system_error if the timeout cannot be configured.
     */
    void setReceiveTimeout(std::chrono::milliseconds timeout);

    /**
     * @brief Return the socket's bound local endpoint.
     *
     * @throws std::system_error if the endpoint cannot be queried.
     */
    [[nodiscard]] UdpEndpoint localEndpoint() const;

    /**
     * @brief Return the underlying descriptor for polling integrations.
     */
    [[nodiscard]] int fd() const noexcept;

private:
    UniqueFd m_socket;
};
