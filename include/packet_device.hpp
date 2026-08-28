#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

/**
 * @brief Packet-oriented descriptor used by the tunnel forwarding loop.
 */
class PacketDevice
{
public:
    virtual ~PacketDevice() = default;

    [[nodiscard]] virtual int fd() const noexcept = 0;

    [[nodiscard]] virtual std::size_t readPacket(
        std::span<std::uint8_t> buffer) = 0;

    virtual void writePacket(std::span<const std::uint8_t> packet) = 0;
};
