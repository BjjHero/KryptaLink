#include "tun.hpp"

#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <stdexcept>
#include <system_error>
#include <sys/ioctl.h>
#include <unistd.h>

TunDevice::TunDevice(const std::string &name)
    : m_name(name)
{
}

void TunDevice::create()
{
    if (isOpen())
    {
        throw std::logic_error("TUN interface is already open");
    }

    if (m_name.empty())
    {
        throw std::invalid_argument("TUN interface name cannot be empty");
    }

    if (m_name.size() >= IFNAMSIZ)
    {
        throw std::invalid_argument(
            "TUN interface name must be shorter than IFNAMSIZ");
    }

    // Open the Linux TUN/TAP driver.
    // The returned file descriptor represents our virtual network interface.
    UniqueFd candidate(::open("/dev/net/tun", O_RDWR));

    if (!candidate)
    {
        throw std::system_error(
            errno,
            std::generic_category(),
            "failed to open /dev/net/tun");
    }

    // Configure the virtual interface.
    ifreq ifr{};

    // IFF_TUN   -> Layer 3 (IP packets)
    // IFF_NO_PI -> Do not prepend the 4-byte packet information header.
    //              We want to read and write raw IP packets only.
    ifr.ifr_flags = static_cast<short>(IFF_TUN | IFF_NO_PI);

    // Assign the requested interface name (e.g. "krypta0").
    std::memcpy(ifr.ifr_name, m_name.data(), m_name.size());

    // Ask the kernel to create and attach the interface.
    if (::ioctl(candidate.get(), TUNSETIFF, &ifr) < 0)
    {
        throw std::system_error(
            errno,
            std::generic_category(),
            "failed to create TUN interface " + m_name);
    }

    m_name = ifr.ifr_name;
    m_fd = std::move(candidate);
}

int TunDevice::fd() const noexcept
{
    return m_fd.get();
}

std::size_t TunDevice::readPacket(std::span<std::uint8_t> buffer)
{
    if (!isOpen())
    {
        throw std::logic_error("cannot read from a closed TUN interface");
    }

    if (buffer.empty())
    {
        throw std::invalid_argument("TUN receive buffer cannot be empty");
    }

    const ssize_t received = ::read(m_fd.get(), buffer.data(), buffer.size());

    if (received < 0)
    {
        throw std::system_error(
            errno,
            std::generic_category(),
            "failed to read packet from TUN interface " + m_name);
    }

    return static_cast<std::size_t>(received);
}

void TunDevice::writePacket(std::span<const std::uint8_t> packet)
{
    if (!isOpen())
    {
        throw std::logic_error("cannot write to a closed TUN interface");
    }

    if (packet.empty())
    {
        throw std::invalid_argument("cannot write an empty TUN packet");
    }

    const ssize_t written = ::write(m_fd.get(), packet.data(), packet.size());

    if (written < 0)
    {
        throw std::system_error(
            errno,
            std::generic_category(),
            "failed to write packet to TUN interface " + m_name);
    }

    if (static_cast<std::size_t>(written) != packet.size())
    {
        throw std::runtime_error(
            "partial packet write to TUN interface " + m_name);
    }
}

bool TunDevice::isOpen() const noexcept
{
    return static_cast<bool>(m_fd);
}

const std::string &TunDevice::name() const noexcept
{
    return m_name;
}
