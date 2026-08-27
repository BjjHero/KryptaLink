#include "tun.hpp"

#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <cstring>
#include <sys/ioctl.h>
#include <unistd.h>

TunDevice::TunDevice(const std::string &name)
    : m_name(name),
      m_fd(-1)
{
}

bool TunDevice::create()
{
    // Open the Linux TUN/TAP driver.
    // The returned file descriptor represents our virtual network interface.
    m_fd = open("/dev/net/tun", O_RDWR);

    if (m_fd < 0)
        return false;

    // Configure the virtual interface.
    ifreq ifr{};

    // IFF_TUN   -> Layer 3 (IP packets)
    // IFF_NO_PI -> Do not prepend the 4-byte packet information header.
    //              We want to read and write raw IP packets only.
    ifr.ifr_flags = static_cast<short>(IFF_TUN | IFF_NO_PI);

    // Assign the requested interface name (e.g. "krypta0").
    std::strncpy(ifr.ifr_name,
                 m_name.c_str(),
                 IFNAMSIZ - 1);

    // Ask the kernel to create and attach the interface.
    if (ioctl(m_fd, TUNSETIFF, &ifr) < 0)
    {
        close(m_fd);
        return false;
    }

    return true;
}

int TunDevice::fd() const
{
    return m_fd;
}
