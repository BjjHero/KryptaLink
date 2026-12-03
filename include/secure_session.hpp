#pragma once

#include "unique_fd.hpp"

#include <netinet/in.h>

#include <array>
#include <cstdint>
#include <functional>
#include <stdexcept>
#include <string_view>

namespace kryptalink
{
class SessionTimeout : public std::runtime_error
{
public:
    using std::runtime_error::runtime_error;
};
using CertificateFingerprint = std::array<unsigned char, 32>;

enum class SessionRole
{
    Initiator,
    Responder,
};

struct SessionCredentials
{
    const char *certificate;
    const char *private_key;
    CertificateFingerprint expected_peer;
    const char *crl_file{nullptr};
};

struct SessionSocket
{
    UniqueFd socket;
    sockaddr_in address{};
};

// The owner wipes key bytes on destruction and clears the source on a move.
struct SessionKey
{
    std::array<unsigned char, 32> bytes{};

    SessionKey() = default;
    SessionKey(const SessionKey &) = delete;
    SessionKey &operator=(const SessionKey &) = delete;
    SessionKey(SessionKey &&other) noexcept;
    SessionKey &operator=(SessionKey &&other) noexcept;
    ~SessionKey();
};

struct SessionKeys
{
    SessionKey send;
    SessionKey receive;
};

[[nodiscard]] CertificateFingerprint parseFingerprint(std::string_view hex);
[[nodiscard]] sockaddr_in sessionAddress(const char *ip, std::uint16_t port);
[[nodiscard]] SessionSocket bindSessionSocket(sockaddr_in address);

// Consumes a bound socket and performs a synchronous, deadline-bounded exchange.
// Keys are returned only after local peer validation and remote key confirmation.
// The caller owns data-plane activation, lifetime, and rekey policy.
[[nodiscard]] SessionKeys establishSession(SessionSocket local,
                                           const sockaddr_in &remote,
                                           const SessionCredentials &credentials,
                                           const char *ca_file, SessionRole role,
                                           const std::function<bool()> &cancel = {});
} // namespace kryptalink
