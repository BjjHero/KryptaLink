#include "encrypted_data.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <array>
#include <memory>
#include <utility>

namespace kryptalink
{
namespace
{
constexpr std::uint64_t kReplayWidth = 64;
using CipherContext = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

std::array<std::uint8_t, 12> nonceFor(std::uint64_t sequence)
{
    std::array<std::uint8_t, 12> nonce{'K', 'L', 'D', '6'};
    for (std::size_t i = nonce.size(); i > 4; --i)
    {
        nonce[i - 1] = static_cast<std::uint8_t>(sequence & 0xff);
        sequence >>= 8;
    }
    return nonce;
}

void requireCrypto(bool ok)
{
    if (!ok)
    {
        throw std::runtime_error("AES-256-GCM packet operation failed");
    }
}

CipherContext makeContext(const SessionKey &key, std::uint64_t sequence, bool encrypt,
                          std::span<const std::uint8_t> header)
{
    CipherContext context{EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free};
    const auto nonce = nonceFor(sequence);
    requireCrypto(context != nullptr &&
                  EVP_CipherInit_ex2(context.get(), EVP_aes_256_gcm(), key.bytes.data(),
                                     nonce.data(), encrypt ? 1 : 0, nullptr) == 1);
    int ignored{};
    requireCrypto(EVP_CipherUpdate(context.get(), nullptr, &ignored, header.data(),
                                   static_cast<int>(header.size())) == 1);
    return context;
}
} // namespace

EncryptedData::EncryptedData(std::uint64_t session_id, SessionKeys keys)
    : m_session_id(session_id), m_keys(std::move(keys))
{
    const std::array<unsigned char, 32> zero{};
    const auto &send = m_keys.send.bytes;
    const auto &receive = m_keys.receive.bytes;
    if (session_id == 0 || send == zero || receive == zero ||
        CRYPTO_memcmp(send.data(), receive.data(), send.size()) == 0)
    {
        throw std::invalid_argument("encrypted data requires a session ID and distinct directional keys");
    }
}

std::vector<std::uint8_t> EncryptedData::seal(std::span<const std::uint8_t> plaintext)
{
    if (plaintext.empty() || plaintext.size() > kMaxEncryptedPlaintext)
    {
        throw std::invalid_argument("unsupported encrypted packet plaintext length");
    }
    if (m_next_sequence > kDataPacketLimit)
    {
        throw std::overflow_error("encrypted packet limit reached; a fresh session is required");
    }

    VpnFrame frame;
    frame.message_type = MessageType::EncryptedData;
    frame.session_id = m_session_id;
    // Consume the nonce even if sealing later fails.
    frame.sequence = m_next_sequence++;
    frame.payload.resize(plaintext.size() + kDataTagSize);
    auto wire = serializeFrame(frame);
    const auto header = std::span(wire).first(kFrameHeaderSize);
    auto context = makeContext(m_keys.send, frame.sequence, true, header);
    auto *ciphertext = wire.data() + kFrameHeaderSize;
    int written{};
    int final_bytes{};
    requireCrypto(EVP_EncryptUpdate(context.get(), ciphertext, &written, plaintext.data(),
                                    static_cast<int>(plaintext.size())) == 1 &&
                  written == static_cast<int>(plaintext.size()) &&
                  EVP_EncryptFinal_ex(context.get(), ciphertext + written, &final_bytes) == 1 &&
                  final_bytes == 0);
    requireCrypto(EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_AEAD_GET_TAG,
                                      static_cast<int>(kDataTagSize),
                                      ciphertext + plaintext.size()) == 1);
    return wire;
}

std::optional<std::vector<std::uint8_t>>
EncryptedData::open(std::span<const std::uint8_t> datagram)
{
    VpnFrame frame;
    try
    {
        frame = parseFrame(datagram);
    }
    catch (const FrameError &)
    {
        return std::nullopt;
    }
    if (frame.message_type != MessageType::EncryptedData || frame.session_id != m_session_id ||
        frame.payload.size() <= kDataTagSize || !canAccept(frame.sequence))
    {
        return std::nullopt;
    }

    const auto size = frame.payload.size() - kDataTagSize;
    auto context = makeContext(m_keys.receive, frame.sequence, false,
                               datagram.first(kFrameHeaderSize));
    requireCrypto(EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_AEAD_SET_TAG,
                                      static_cast<int>(kDataTagSize),
                                      frame.payload.data() + size) == 1);
    std::vector<std::uint8_t> plaintext(size + EVP_MAX_BLOCK_LENGTH);
    int written{};
    const int updated = EVP_DecryptUpdate(context.get(), plaintext.data(), &written,
                                         frame.payload.data(), static_cast<int>(size));
    if (updated != 1 || written != static_cast<int>(size))
    {
        OPENSSL_cleanse(plaintext.data(), plaintext.size());
        requireCrypto(false);
    }
    int final_bytes{};
    if (EVP_DecryptFinal_ex(context.get(), plaintext.data() + written, &final_bytes) != 1)
    {
        OPENSSL_cleanse(plaintext.data(), plaintext.size());
        return std::nullopt;
    }
    if (final_bytes != 0)
    {
        OPENSSL_cleanse(plaintext.data(), plaintext.size());
        requireCrypto(false);
    }
    plaintext.resize(size);
    markAccepted(frame.sequence);
    return plaintext;
}

bool EncryptedData::canAccept(std::uint64_t sequence) const noexcept
{
    if (sequence == 0 || sequence > kDataPacketLimit)
    {
        return false;
    }
    if (sequence > m_highest_seen)
    {
        return true;
    }
    const auto age = m_highest_seen - sequence;
    return age < kReplayWidth && (m_seen & (std::uint64_t{1} << age)) == 0;
}

void EncryptedData::markAccepted(std::uint64_t sequence) noexcept
{
    if (sequence > m_highest_seen)
    {
        const auto jump = sequence - m_highest_seen;
        m_seen = jump < kReplayWidth ? m_seen << jump : 0;
        m_highest_seen = sequence;
    }
    m_seen |= std::uint64_t{1} << (m_highest_seen - sequence);
}
} // namespace kryptalink
