#include "udp_socket.hpp"

#include <arpa/inet.h>
#include <cstring>
#include <stdexcept>
#include <sys/socket.h>
#include <unistd.h>

UdpSocket::UdpSocket()
{
    // Create an IPv4 UDP socket.
    m_socket = socket(AF_INET, SOCK_DGRAM, 0);

    if (m_socket < 0)
    {
        throw std::runtime_error("Failed to create UDP socket.");
    }
}

UdpSocket::~UdpSocket()
{
    if (m_socket >= 0)
    {
        close(m_socket);
    }
}

UdpSocket::UdpSocket(UdpSocket &&other) noexcept
{
    m_socket = other.m_socket;
    other.m_socket = -1;
}

UdpSocket &UdpSocket::operator=(UdpSocket &&other) noexcept
{
    if (this != &other)
    {
        if (m_socket >= 0)
        {
            close(m_socket);
        }

        m_socket = other.m_socket;
        other.m_socket = -1;
    }

    return *this;
}

bool UdpSocket::bind(uint16_t port)
{
    sockaddr_in address{};

    address.sin_family = AF_INET;
    address.sin_addr.s_addr = INADDR_ANY;
    address.sin_port = htons(port);

    return ::bind(
               m_socket,
               reinterpret_cast<sockaddr *>(&address),
               sizeof(address)) == 0;
}

bool UdpSocket::connect(const std::string &address,
                        uint16_t port)
{
    sockaddr_in remote{};

    remote.sin_family = AF_INET;
    remote.sin_port = htons(port);

    if (inet_pton(AF_INET,
                  address.c_str(),
                  &remote.sin_addr) != 1)
    {
        return false;
    }

    return ::connect(
               m_socket,
               reinterpret_cast<sockaddr *>(&remote),
               sizeof(remote)) == 0;
}

ssize_t UdpSocket::send(const uint8_t *data,
                        size_t length)
{
    return ::send(
        m_socket,
        data,
        length,
        0);
}

ssize_t UdpSocket::receive(uint8_t *buffer,
                           size_t length)
{
    return ::recv(
        m_socket,
        buffer,
        length,
        0);
}

ssize_t UdpSocket::receiveFrom(uint8_t *buffer,
                               size_t length,
                               UdpEndpoint &sender)
{
    return ::recvfrom(
        m_socket,
        buffer,
        length,
        0,
        reinterpret_cast<sockaddr *>(&sender.address),
        &sender.length);
}

ssize_t UdpSocket::sendTo(const uint8_t *data,
                          size_t length,
                          const UdpEndpoint &endpoint)
{
    return ::sendto(
        m_socket,
        data,
        length,
        0,
        reinterpret_cast<const sockaddr *>(&endpoint.address),
        endpoint.length);
}