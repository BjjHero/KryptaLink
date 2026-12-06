#pragma once

#include "secure_session.hpp"
#include "tunnel_runtime.hpp"

#include <optional>

namespace kryptalink
{
inline constexpr std::size_t kDataTagSize = 16;
inline constexpr std::size_t kMaxEncryptedPlaintext = kMaxFramePayloadSize - kDataTagSize;
inline constexpr std::uint64_t kDataPacketLimit = std::uint64_t{1} << 24;

// Use one object per fresh session key pair. The sender owns nonce allocation
// and the receiver owns replay state. Calls on an instance must be serialized.
class EncryptedData final : public TunnelProtection
{
public:
    EncryptedData(std::uint64_t session_id, SessionKeys keys);
    EncryptedData(const EncryptedData &) = delete;
    EncryptedData &operator=(const EncryptedData &) = delete;

    [[nodiscard]] std::size_t plaintextLimit() const noexcept override
    {
        return kMaxEncryptedPlaintext;
    }

    [[nodiscard]] std::vector<std::uint8_t> seal(std::span<const std::uint8_t> plaintext) override;
    [[nodiscard]] bool rekeyRecommended() const noexcept
    {
        return m_next_sequence > kDataPacketLimit / 2;
    }

    // Invalid peer input returns nullopt. Local cryptographic failures throw.
    [[nodiscard]] std::optional<std::vector<std::uint8_t>>
    open(std::span<const std::uint8_t> datagram) override;

private:
    [[nodiscard]] bool canAccept(std::uint64_t sequence) const noexcept;
    void markAccepted(std::uint64_t sequence) noexcept;

    std::uint64_t m_session_id;
    SessionKeys m_keys;
    std::uint64_t m_next_sequence{1};
    std::uint64_t m_highest_seen{0};
    std::uint64_t m_seen{0};
};
} // namespace kryptalink
