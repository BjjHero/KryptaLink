/**
 * @brief Represents a Linux TUN virtual network interface.
 *
 * A TUN device operates at Layer 3 of the OSI model and exchanges
 * raw IP packets with user space. KryptaLink uses this interface
 * as the entry and exit point for encrypted VPN traffic.
 */
#include <string>
class TunDevice
{
public:
    /**
     * @brief Creates a virtual interface.
     *
     * @param name Interface name (e.g. "krypta0").
     */
    explicit TunDevice(const std::string &name);

    /**
     * @brief Creates and configures the TUN interface.
     *
     * @return true if the interface was successfully created.
     */
    bool create();

    /**
     * @brief Returns the underlying file descriptor.
     */
    int fd() const;

private:
    std::string m_name;
    int m_fd;
};