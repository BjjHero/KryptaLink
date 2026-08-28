#pragma once

#include <cstdint>
#include <optional>
#include <span>

namespace kryptalink
{
enum class Ipv4ValidationError
{
    TooShort,
    UnsupportedVersion,
    InvalidHeaderLength,
    InvalidTotalLength,
};

[[nodiscard]] std::optional<Ipv4ValidationError> validateIpv4Packet(
    std::span<const std::uint8_t> packet) noexcept;

[[nodiscard]] const char *ipv4ValidationErrorName(
    Ipv4ValidationError error) noexcept;
} // namespace kryptalink
