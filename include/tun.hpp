#pragma once

#include "packet_device.hpp"
#include "unique_fd.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>

/**
 * @brief Represents a Linux TUN virtual network interface.
 *
 * A TUN device operates at Layer 3 of the OSI model and exchanges
 * raw IP packets with user space. KryptaLink uses this interface
 * as the entry and exit point for encrypted VPN traffic.
 */
class TunDevice final : public PacketDevice
{
public:
    /**
     * @brief Creates a virtual interface.
     *
     * @param name Interface name (e.g. "krypta0").
     */
    explicit TunDevice(const std::string &name);

    TunDevice(const TunDevice &) = delete;
    TunDevice &operator=(const TunDevice &) = delete;

    TunDevice(TunDevice &&) noexcept = default;
    TunDevice &operator=(TunDevice &&) noexcept = default;

    /**
     * @brief Creates and configures the TUN interface.
     *
     * @throws std::invalid_argument if the requested name is invalid.
     * @throws std::system_error if the device cannot be opened or configured.
     */
    void create();

    /**
     * @brief Returns the underlying file descriptor.
     */
    [[nodiscard]] int fd() const noexcept override;

    [[nodiscard]] std::size_t readPacket(
        std::span<std::uint8_t> buffer) override;

    void writePacket(std::span<const std::uint8_t> packet) override;

    /**
     * @brief Returns whether the interface owns an open descriptor.
     */
    [[nodiscard]] bool isOpen() const noexcept;

    /**
     * @brief Returns the requested or kernel-assigned interface name.
     */
    [[nodiscard]] const std::string &name() const noexcept;

private:
    std::string m_name;
    UniqueFd m_fd;
};
