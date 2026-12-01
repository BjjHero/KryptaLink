#include "udp_socket.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <stdexcept>
#include <system_error>
#include <sys/socket.h>
#include <sys/time.h>

namespace
{
[[noreturn]] void throwSystemError(const char *operation)
{
    throw std::system_error(errno, std::generic_category(), operation);
}
} // namespace

UdpSocket::UdpSocket()
    : m_socket(::socket(AF_INET, SOCK_DGRAM, 0))
{
    if (!m_socket)
    {
        throwSystemError("failed to create UDP socket");
    }
}

void UdpSocket::bind(std::uint16_t port, const std::string &local_address)
{
    sockaddr_in address{};

    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    if (::inet_pton(AF_INET, local_address.c_str(), &address.sin_addr) != 1)
    {
        throw std::invalid_argument("invalid local IPv4 address: " + local_address);
    }

    if (::bind(
            m_socket.get(),
            reinterpret_cast<sockaddr *>(&address),
            sizeof(address)) < 0)
    {
        throwSystemError("failed to bind UDP socket");
    }
}

void UdpSocket::connect(const std::string &address, std::uint16_t port)
{
    sockaddr_in remote{};

    remote.sin_family = AF_INET;
    remote.sin_port = htons(port);

    if (::inet_pton(AF_INET, address.c_str(), &remote.sin_addr) != 1)
    {
        throw std::invalid_argument("invalid IPv4 address: " + address);
    }

    if (::connect(
            m_socket.get(),
            reinterpret_cast<sockaddr *>(&remote),
            sizeof(remote)) < 0)
    {
        throwSystemError("failed to connect UDP socket");
    }
}

std::size_t UdpSocket::send(const std::uint8_t *data, std::size_t length)
{
    const ssize_t sent = ::send(m_socket.get(), data, length, 0);

    if (sent < 0)
    {
        throwSystemError("failed to send UDP datagram");
    }

    return static_cast<std::size_t>(sent);
}

DatagramRead UdpSocket::receive(std::uint8_t *buffer, std::size_t length)
{
    const ssize_t received = ::recv(m_socket.get(), buffer, length, MSG_TRUNC);

    if (received < 0)
    {
        throwSystemError("failed to receive UDP datagram");
    }

    const std::size_t datagram_size = static_cast<std::size_t>(received);
    return DatagramRead{
        .datagram_size = datagram_size,
        .truncated = datagram_size > length,
    };
}

DatagramRead UdpSocket::receiveFrom(
    std::uint8_t *buffer,
    std::size_t length,
    UdpEndpoint &sender)
{
    sender.length = sizeof(sender.address);

    const ssize_t received = ::recvfrom(
        m_socket.get(),
        buffer,
        length,
        MSG_TRUNC,
        reinterpret_cast<sockaddr *>(&sender.address),
        &sender.length);

    if (received < 0)
    {
        throwSystemError("failed to receive UDP datagram");
    }

    const std::size_t datagram_size = static_cast<std::size_t>(received);
    return DatagramRead{
        .datagram_size = datagram_size,
        .truncated = datagram_size > length,
    };
}

std::size_t UdpSocket::sendTo(
    const std::uint8_t *data,
    std::size_t length,
    const UdpEndpoint &endpoint)
{
    const ssize_t sent = ::sendto(
        m_socket.get(),
        data,
        length,
        0,
        reinterpret_cast<const sockaddr *>(&endpoint.address),
        endpoint.length);

    if (sent < 0)
    {
        throwSystemError("failed to send UDP datagram");
    }

    return static_cast<std::size_t>(sent);
}

void UdpSocket::setReceiveTimeout(std::chrono::milliseconds timeout)
{
    if (timeout.count() < 0)
    {
        throw std::invalid_argument("UDP receive timeout cannot be negative");
    }

    const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(timeout);
    const auto microseconds = std::chrono::duration_cast<std::chrono::microseconds>(
        timeout - seconds);

    timeval value{};
    value.tv_sec = static_cast<decltype(value.tv_sec)>(seconds.count());
    value.tv_usec = static_cast<decltype(value.tv_usec)>(microseconds.count());

    if (::setsockopt(
            m_socket.get(),
            SOL_SOCKET,
            SO_RCVTIMEO,
            &value,
            sizeof(value)) < 0)
    {
        throwSystemError("failed to set UDP receive timeout");
    }
}

UdpEndpoint UdpSocket::localEndpoint() const
{
    UdpEndpoint endpoint;

    if (::getsockname(
            m_socket.get(),
            reinterpret_cast<sockaddr *>(&endpoint.address),
            &endpoint.length) < 0)
    {
        throwSystemError("failed to read UDP local endpoint");
    }

    return endpoint;
}

int UdpSocket::fd() const noexcept
{
    return m_socket.get();
}
