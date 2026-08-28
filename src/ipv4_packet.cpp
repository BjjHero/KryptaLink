#include "ipv4_packet.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace kryptalink
{
std::optional<Ipv4ValidationError> validateIpv4Packet(
    std::span<const std::uint8_t> packet) noexcept
{
    constexpr std::size_t kMinimumHeaderSize = 20;

    if (packet.size() < kMinimumHeaderSize)
    {
        return Ipv4ValidationError::TooShort;
    }

    const std::uint8_t version = packet[0] >> 4U;
    if (version != 4)
    {
        return Ipv4ValidationError::UnsupportedVersion;
    }

    const std::uint8_t header_words = packet[0] & 0x0fU;
    const std::size_t header_size =
        static_cast<std::size_t>(header_words) * 4U;

    if (header_size < kMinimumHeaderSize || header_size > packet.size())
    {
        return Ipv4ValidationError::InvalidHeaderLength;
    }

    const std::uint16_t total_length = static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(packet[2]) << 8U) |
        static_cast<std::uint16_t>(packet[3]));

    if (total_length < header_size || total_length != packet.size())
    {
        return Ipv4ValidationError::InvalidTotalLength;
    }

    return std::nullopt;
}

const char *ipv4ValidationErrorName(Ipv4ValidationError error) noexcept
{
    switch (error)
    {
    case Ipv4ValidationError::TooShort:
        return "too-short";
    case Ipv4ValidationError::UnsupportedVersion:
        return "unsupported-version";
    case Ipv4ValidationError::InvalidHeaderLength:
        return "invalid-header-length";
    case Ipv4ValidationError::InvalidTotalLength:
        return "invalid-total-length";
    }

    return "unknown";
}
} // namespace kryptalink
