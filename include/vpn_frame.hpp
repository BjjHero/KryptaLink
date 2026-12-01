#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace kryptalink
{
inline constexpr std::uint8_t kProtocolVersion = 1;
inline constexpr std::size_t kFrameHeaderSize = 28;
inline constexpr std::size_t kMaxFramePayloadSize = 1400;
inline constexpr std::size_t kMaxFrameSize =
    kFrameHeaderSize + kMaxFramePayloadSize;
inline constexpr std::uint16_t kSupportedFrameFlags = 0;

enum class MessageType : std::uint8_t
{
    Data = 1,
    HandshakeInitiation = 2,
    HandshakeResponse = 3,
    Keepalive = 4,
    EncryptedData = 5,
};

enum class FrameErrorCode
{
    TruncatedHeader,
    FrameTooLarge,
    InvalidMagic,
    UnsupportedVersion,
    UnsupportedMessageType,
    UnsupportedFlags,
    NonZeroReservedField,
    PayloadTooLarge,
    LengthMismatch,
};

class FrameError final : public std::runtime_error
{
public:
    FrameError(FrameErrorCode code, const std::string &message);

    [[nodiscard]] FrameErrorCode code() const noexcept;

private:
    FrameErrorCode m_code;
};

struct VpnFrame
{
    std::uint8_t version{kProtocolVersion};
    MessageType message_type{MessageType::Data};
    std::uint16_t flags{0};
    std::uint64_t session_id{0};
    std::uint64_t sequence{0};
    std::vector<std::uint8_t> payload;

    bool operator==(const VpnFrame &) const = default;
};

/**
 * @brief Serialize a VPN frame into the version-1 network wire format.
 *
 * @throws FrameError if metadata is unsupported or the payload exceeds the
 * configured frame limit.
 */
[[nodiscard]] std::vector<std::uint8_t> serializeFrame(const VpnFrame &frame);

/**
 * @brief Parse and validate one complete VPN datagram.
 *
 * @throws FrameError if the datagram is truncated, oversized, unsupported, or
 * structurally inconsistent.
 */
[[nodiscard]] VpnFrame parseFrame(std::span<const std::uint8_t> datagram);
} // namespace kryptalink
