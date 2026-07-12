#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include "udp_endpoint.hpp"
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
    ~UdpSocket();

    UdpSocket(const UdpSocket &) = delete;
    UdpSocket &operator=(const UdpSocket &) = delete;

    UdpSocket(UdpSocket &&) noexcept;
    UdpSocket &operator=(UdpSocket &&) noexcept;

    /**
     * @brief Bind the socket to a local UDP port.
     *
     * @param port Local port.
     * @return true on success.
     */
    bool bind(uint16_t port);

    /**
     * @brief Connect the socket to a remote endpoint.
     *
     * After connecting, send() and receive() may be used without
     * specifying a destination address.
     */
    bool connect(const std::string &address,
                 uint16_t port);

    /**
     * @brief Send a datagram.
     */
    ssize_t send(const uint8_t *data,
                 size_t length);

    /**
     * @brief Receive a datagram.
     */
    ssize_t receive(uint8_t *buffer,
                    size_t length);

    /**
     * @brief Send a datagram to a remote endpoint.
     */
    ssize_t sendTo(const uint8_t *data,
                   size_t length,
                   const UdpEndpoint &endpoint);

    /**
     * @brief Receive a datagram and retrieve the sender.
     */
    ssize_t receiveFrom(uint8_t *buffer,
                        size_t length,
                        UdpEndpoint &sender);

private:
    int m_socket{-1};
};