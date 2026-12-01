#include "vpn_frame.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace kryptalink
{
namespace
{
constexpr std::array<std::uint8_t, 4> kMagic{'K', 'R', 'T', 'L'};

constexpr std::size_t kVersionOffset = 4;
constexpr std::size_t kMessageTypeOffset = 5;
constexpr std::size_t kFlagsOffset = 6;
constexpr std::size_t kSessionIdOffset = 8;
constexpr std::size_t kSequenceOffset = 16;
constexpr std::size_t kPayloadLengthOffset = 24;
constexpr std::size_t kReservedOffset = 26;

[[nodiscard]] bool isSupportedMessageType(MessageType type) noexcept
{
    switch (type)
    {
    case MessageType::Data:
    case MessageType::HandshakeInitiation:
    case MessageType::HandshakeResponse:
    case MessageType::Keepalive:
    case MessageType::EncryptedData:
        return true;
    }

    return false;
}

void appendU16(std::vector<std::uint8_t> &output, std::uint16_t value)
{
    output.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xffU));
    output.push_back(static_cast<std::uint8_t>(value & 0xffU));
}

void appendU64(std::vector<std::uint8_t> &output, std::uint64_t value)
{
    for (int shift = 56; shift >= 0; shift -= 8)
    {
        output.push_back(
            static_cast<std::uint8_t>((value >> shift) & 0xffU));
    }
}

[[nodiscard]] std::uint16_t readU16(
    std::span<const std::uint8_t> input,
    std::size_t offset) noexcept
{
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(input[offset]) << 8U) |
        static_cast<std::uint16_t>(input[offset + 1]));
}

[[nodiscard]] std::uint64_t readU64(
    std::span<const std::uint8_t> input,
    std::size_t offset) noexcept
{
    std::uint64_t value = 0;

    for (std::size_t index = 0; index < sizeof(value); ++index)
    {
        value = (value << 8U) | input[offset + index];
    }

    return value;
}

void validateFrameMetadata(const VpnFrame &frame)
{
    if (frame.version != kProtocolVersion)
    {
        throw FrameError(
            FrameErrorCode::UnsupportedVersion,
            "unsupported KryptaLink protocol version");
    }

    if (!isSupportedMessageType(frame.message_type))
    {
        throw FrameError(
            FrameErrorCode::UnsupportedMessageType,
            "unsupported KryptaLink message type");
    }

    if ((frame.flags & ~kSupportedFrameFlags) != 0)
    {
        throw FrameError(
            FrameErrorCode::UnsupportedFlags,
            "unsupported KryptaLink frame flags");
    }

    if (frame.payload.size() > kMaxFramePayloadSize)
    {
        throw FrameError(
            FrameErrorCode::PayloadTooLarge,
            "KryptaLink frame payload exceeds the configured limit");
    }
}
} // namespace

FrameError::FrameError(FrameErrorCode code, const std::string &message)
    : std::runtime_error(message),
      m_code(code)
{
}

FrameErrorCode FrameError::code() const noexcept
{
    return m_code;
}

std::vector<std::uint8_t> serializeFrame(const VpnFrame &frame)
{
    validateFrameMetadata(frame);

    std::vector<std::uint8_t> output;
    output.reserve(kFrameHeaderSize + frame.payload.size());

    output.insert(output.end(), kMagic.begin(), kMagic.end());
    output.push_back(frame.version);
    output.push_back(static_cast<std::uint8_t>(frame.message_type));
    appendU16(output, frame.flags);
    appendU64(output, frame.session_id);
    appendU64(output, frame.sequence);
    appendU16(output, static_cast<std::uint16_t>(frame.payload.size()));
    appendU16(output, 0);
    output.insert(output.end(), frame.payload.begin(), frame.payload.end());

    return output;
}

VpnFrame parseFrame(std::span<const std::uint8_t> datagram)
{
    if (datagram.size() < kFrameHeaderSize)
    {
        throw FrameError(
            FrameErrorCode::TruncatedHeader,
            "KryptaLink frame header is truncated");
    }

    if (datagram.size() > kMaxFrameSize)
    {
        throw FrameError(
            FrameErrorCode::FrameTooLarge,
            "KryptaLink frame exceeds the configured datagram limit");
    }

    if (!std::equal(kMagic.begin(), kMagic.end(), datagram.begin()))
    {
        throw FrameError(
            FrameErrorCode::InvalidMagic,
            "invalid KryptaLink frame magic");
    }

    VpnFrame frame;
    frame.version = datagram[kVersionOffset];
    frame.message_type = static_cast<MessageType>(datagram[kMessageTypeOffset]);
    frame.flags = readU16(datagram, kFlagsOffset);
    frame.session_id = readU64(datagram, kSessionIdOffset);
    frame.sequence = readU64(datagram, kSequenceOffset);

    validateFrameMetadata(frame);

    const std::uint16_t payload_length =
        readU16(datagram, kPayloadLengthOffset);
    const std::uint16_t reserved = readU16(datagram, kReservedOffset);

    if (reserved != 0)
    {
        throw FrameError(
            FrameErrorCode::NonZeroReservedField,
            "KryptaLink reserved frame field must be zero");
    }

    if (payload_length > kMaxFramePayloadSize)
    {
        throw FrameError(
            FrameErrorCode::PayloadTooLarge,
            "declared KryptaLink payload exceeds the configured limit");
    }

    const std::size_t expected_size = kFrameHeaderSize + payload_length;

    if (datagram.size() != expected_size)
    {
        throw FrameError(
            FrameErrorCode::LengthMismatch,
            "KryptaLink payload length does not match datagram size");
    }

    frame.payload.assign(
        datagram.begin() + static_cast<std::ptrdiff_t>(kFrameHeaderSize),
        datagram.end());

    return frame;
}
} // namespace kryptalink
