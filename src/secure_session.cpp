#include "secure_session.hpp"
#include "session_clock.hpp"

#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/kdf.h>
#include <openssl/ssl.h>
#include <openssl/pem.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace kryptalink
{
SessionKey::SessionKey(SessionKey &&other) noexcept : bytes(other.bytes)
{
    OPENSSL_cleanse(other.bytes.data(), other.bytes.size());
}

SessionKey &SessionKey::operator=(SessionKey &&other) noexcept
{
    if (this != &other)
    {
        OPENSSL_cleanse(bytes.data(), bytes.size());
        bytes = other.bytes;
        OPENSSL_cleanse(other.bytes.data(), other.bytes.size());
    }
    return *this;
}

SessionKey::~SessionKey()
{
    OPENSSL_cleanse(bytes.data(), bytes.size());
}

namespace
{
using Bytes = CertificateFingerprint;
using Clock = SessionClock;
using namespace std::chrono_literals;

template <typename T, auto Free>
using OpenSslPtr = std::unique_ptr<T, decltype(Free)>;

struct DirectionalKeys
{
    SessionKey initiator_to_responder;
    SessionKey responder_to_initiator;
};

struct Peer
{
    OpenSslPtr<SSL, SSL_free> ssl{nullptr, SSL_free};
    Bytes expected_peer{};
    bool finished{false};
    short events{POLLIN};
};

void require(bool ok, const char *operation)
{
    if (!ok)
    {
        const auto error = ERR_peek_last_error();
        if (error != 0)
        {
            std::array<char, 256> detail{};
            ERR_error_string_n(error, detail.data(), detail.size());
            throw std::runtime_error(std::string(operation) + ": " + detail.data());
        }
        throw std::runtime_error(operation);
    }
}

void checkSystem(int result, const char *operation)
{
    if (result < 0)
    {
        throw std::system_error(errno, std::generic_category(), operation);
    }
}

[[noreturn]] void failSsl(const char *operation, int ssl_error, int system_error)
{
    // SSL_ERROR_SYSCALL can leave the OpenSSL queue empty. Preserve errno
    // captured immediately after the failed I/O rather than hiding its cause.
    const auto library_error = ERR_peek_last_error();
    std::string detail(operation);
    if (ssl_error == SSL_ERROR_SYSCALL)
    {
        detail += " (SSL_ERROR_SYSCALL, errno=" + std::to_string(system_error) + ")";
        if (system_error != 0 && library_error == 0)
            throw std::system_error(system_error, std::generic_category(), detail);
    }
    else if (ssl_error == SSL_ERROR_ZERO_RETURN)
        detail += " (SSL_ERROR_ZERO_RETURN)";
    else
        detail += " (SSL_get_error=" + std::to_string(ssl_error) + ")";
    if (library_error != 0)
    {
        std::array<char, 256> message{};
        ERR_error_string_n(library_error, message.data(), message.size());
        detail += ": ";
        detail += message.data();
    }
    throw std::runtime_error(detail);
}

void freeCrlInfo(STACK_OF(X509_INFO) *info)
{
    sk_X509_INFO_pop_free(info, X509_INFO_free);
}

void configureRevocation(SSL_CTX *context, const char *path)
{
    if (path == nullptr) return;
    OpenSslPtr<BIO, BIO_free> input{BIO_new_file(path, "r"), BIO_free};
    require(input != nullptr, "open configured CRL file");
    const auto rejectPassword = [](char *, int, int, void *) { return 0; };
    OpenSslPtr<STACK_OF(X509_INFO), freeCrlInfo> entries{
        PEM_X509_INFO_read_bio(input.get(), nullptr, rejectPassword, nullptr), freeCrlInfo};
    require(entries != nullptr && sk_X509_INFO_num(entries.get()) > 0, "parse configured CRL bundle");
    for (int index = 0; index < sk_X509_INFO_num(entries.get()); ++index)
    {
        const auto *entry = sk_X509_INFO_value(entries.get(), index);
        require(entry->crl != nullptr && entry->x509 == nullptr && entry->x_pkey == nullptr,
                "CRL bundle must contain only PEM CRLs");
        require(X509_STORE_add_crl(SSL_CTX_get_cert_store(context), entry->crl) == 1, "load configured CRL");
    }
    require(X509_VERIFY_PARAM_set_flags(SSL_CTX_get0_param(context),
                X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL) == 1, "enable chain CRL checks");
}

Peer makePeer(const SessionSocket &local, const sockaddr_in &remote, const SessionCredentials &config,
              const char *ca_file, bool responder)
{
    checkSystem(::connect(local.socket.get(),
                          reinterpret_cast<const sockaddr *>(&remote),
                          sizeof(remote)), "connect");

    OpenSslPtr<SSL_CTX, SSL_CTX_free> context{SSL_CTX_new(DTLS_method()), SSL_CTX_free};
    require(context != nullptr, "create DTLS context");
    require(SSL_CTX_set_min_proto_version(context.get(), DTLS1_2_VERSION) == 1 &&
            SSL_CTX_set_max_proto_version(context.get(), DTLS1_2_VERSION) == 1,
            "require DTLS 1.2");
    require(SSL_CTX_set1_groups_list(context.get(), "X25519") == 1, "require X25519");
    require(SSL_CTX_set_cipher_list(context.get(), "ECDHE-RSA-AES128-GCM-SHA256") == 1,
            "configure DTLS cipher");
    SSL_CTX_set_options(context.get(), SSL_OP_NO_TICKET | SSL_OP_NO_RENEGOTIATION);
    SSL_CTX_set_session_cache_mode(context.get(), SSL_SESS_CACHE_OFF);

    require(SSL_CTX_load_verify_locations(context.get(), ca_file, nullptr) == 1,
            "load lab CA");
    configureRevocation(context.get(), config.crl_file);
    require(SSL_CTX_use_certificate_chain_file(context.get(), config.certificate) == 1,
            "load peer certificate");
    require(SSL_CTX_use_PrivateKey_file(context.get(), config.private_key, SSL_FILETYPE_PEM) == 1 &&
            SSL_CTX_check_private_key(context.get()) == 1, "load matching private key");
    SSL_CTX_set_verify(context.get(),
                       responder ? SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT
                                 : SSL_VERIFY_PEER,
                       nullptr);

    Peer peer;
    peer.expected_peer = config.expected_peer;
    peer.ssl.reset(SSL_new(context.get()));
    require(peer.ssl != nullptr, "create DTLS peer");
    OpenSslPtr<BIO_ADDR, BIO_ADDR_free> address{BIO_ADDR_new(), BIO_ADDR_free};
    require(address != nullptr &&
            BIO_ADDR_rawmake(address.get(), AF_INET, &remote.sin_addr,
                             sizeof(remote.sin_addr), remote.sin_port) == 1,
            "build BIO peer address");
    OpenSslPtr<BIO, BIO_free> bio{BIO_new_dgram(local.socket.get(), BIO_NOCLOSE), BIO_free};
    require(bio != nullptr && BIO_ctrl_set_connected(bio.get(), address.get()) == 1,
            "attach connected datagram BIO");
    BIO *owned_bio = bio.release();
    SSL_set_bio(peer.ssl.get(), owned_bio, owned_bio);
    if (responder)
    {
        SSL_set_accept_state(peer.ssl.get());
    }
    else
    {
        SSL_set_connect_state(peer.ssl.get());
    }
    return peer;
}

void advance(Peer &peer)
{
    ERR_clear_error();
    errno = 0;
    const int result = SSL_do_handshake(peer.ssl.get());
    const int system_error = errno;
    if (result == 1)
    {
        peer.finished = true;
        return;
    }
    const int error = SSL_get_error(peer.ssl.get(), result);
    if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE)
        failSsl("DTLS handshake failed", error, system_error);
    peer.events = error == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT;
}

std::chrono::milliseconds nextWait(SSL *ssl, Clock::time_point deadline)
{
    const auto remaining = deadline - Clock::now();
    if (remaining <= Clock::duration::zero()) throw SessionTimeout("DTLS operation timed out");
    auto wait = std::chrono::ceil<std::chrono::milliseconds>(remaining);
    timeval timer{};
    if (DTLSv1_get_timeout(ssl, &timer) == 1)
    {
        wait = std::min(wait, std::chrono::ceil<std::chrono::milliseconds>(
                                  std::chrono::seconds(timer.tv_sec) +
                                  std::chrono::microseconds(timer.tv_usec)));
    }
    return wait;
}

void waitForPeer(SSL *ssl, int fd, short events, Clock::time_point deadline,
                 const std::function<bool()> &cancel)
{
    require(!cancel || !cancel(), "DTLS session cancelled");
    pollfd socket{fd, events, 0};
    const auto wait = std::min(nextWait(ssl, deadline), 100ms);
    const int ready = ::poll(&socket, 1, static_cast<int>(wait.count()));
    if (ready < 0 && errno == EINTR)
    {
        return;
    }
    checkSystem(ready, "poll");
    if (Clock::now() >= deadline) throw SessionTimeout("DTLS operation timed out");
    ERR_clear_error();
    require(DTLSv1_handle_timeout(ssl) >= 0, "DTLS retransmission failed");
}

void verifyPeer(const Peer &peer)
{
    SSL *ssl = peer.ssl.get();
    require(SSL_get_verify_result(ssl) == X509_V_OK, "certificate validation failed");
    require(SSL_version(ssl) == DTLS1_2_VERSION && SSL_get_negotiated_group(ssl) == NID_X25519 &&
            SSL_get_extms_support(ssl) == 1 && SSL_session_reused(ssl) == 0,
            "expected fresh DTLS 1.2 session with X25519 and Extended Master SessionKey");

    X509 *certificate = SSL_get0_peer_certificate(ssl);
    Bytes fingerprint{};
    unsigned length{};
    require(certificate != nullptr &&
            X509_digest(certificate, EVP_sha256(), fingerprint.data(), &length) == 1 &&
            length == fingerprint.size(), "read peer certificate fingerprint");
    require(CRYPTO_memcmp(fingerprint.data(), peer.expected_peer.data(), fingerprint.size()) == 0,
            "peer certificate fingerprint mismatch");
}

void deriveKey(SessionKey &seed, SessionKey &output, std::string_view label)
{
    OpenSslPtr<EVP_KDF, EVP_KDF_free> kdf{EVP_KDF_fetch(nullptr, "HKDF", nullptr), EVP_KDF_free};
    require(kdf != nullptr, "fetch HKDF");
    OpenSslPtr<EVP_KDF_CTX, EVP_KDF_CTX_free> context{EVP_KDF_CTX_new(kdf.get()), EVP_KDF_CTX_free};
    require(context != nullptr, "create HKDF context");
    char digest[] = "SHA256";
    char mode[] = "EXTRACT_AND_EXPAND";
    std::string info(label);
    Bytes salt{};
    const OSSL_PARAM parameters[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0),
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_MODE, mode, 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, seed.bytes.data(), seed.bytes.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, salt.data(), salt.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, info.data(), info.size()),
        OSSL_PARAM_construct_end(),
    };
    require(EVP_KDF_derive(context.get(), output.bytes.data(), output.bytes.size(), parameters) == 1,
            "derive directional key");
}

void deriveKeys(const Peer &peer, DirectionalKeys &keys)
{
    constexpr std::string_view label = "EXPORTER-KryptaLink-M5-v1";
    SessionKey seed;
    require(SSL_export_keying_material(peer.ssl.get(), seed.bytes.data(), seed.bytes.size(),
                                       label.data(), label.size(), nullptr, 0, 0) == 1,
            "export DTLS session seed");
    deriveKey(seed, keys.initiator_to_responder, "KryptaLink M5 v1 initiator to responder");
    deriveKey(seed, keys.responder_to_initiator, "KryptaLink M5 v1 responder to initiator");
}

bool equal(const SessionKey &left, const SessionKey &right)
{
    return CRYPTO_memcmp(left.bytes.data(), right.bytes.data(), left.bytes.size()) == 0;
}

void exchangeProof(SSL *ssl, int fd, SessionKey &proof, bool write, Clock::time_point deadline,
                    const std::function<bool()> &cancel)
{
    while (true)
    {
        if (Clock::now() >= deadline) throw SessionTimeout("DTLS confirmation timed out");
        require(!cancel || !cancel(), "DTLS session cancelled");
        ERR_clear_error();
        std::size_t transferred{};
        errno = 0;
        const int result = write
            ? SSL_write_ex(ssl, proof.bytes.data(), proof.bytes.size(), &transferred)
            : SSL_read_ex(ssl, proof.bytes.data(), proof.bytes.size(), &transferred);
        const int system_error = errno;
        if (result == 1)
        {
            require(transferred == proof.bytes.size(), "invalid DTLS confirmation length");
            return;
        }
        const int error = SSL_get_error(ssl, result);
        if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE)
            failSsl("DTLS confirmation failed", error, system_error);
        waitForPeer(ssl, fd, error == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT, deadline, cancel);
    }
}

} // namespace

CertificateFingerprint parseFingerprint(std::string_view hex)
{
    Bytes digest{};
    if (hex.size() != digest.size() * 2)
    {
        throw std::invalid_argument("expected 64 hexadecimal fingerprint digits");
    }
    for (std::size_t i = 0; i < digest.size(); ++i)
    {
        const char *start = hex.data() + 2 * i;
        unsigned value{};
        const auto parsed = std::from_chars(start, start + 2, value, 16);
        if (parsed.ec != std::errc{} || parsed.ptr != start + 2)
        {
            throw std::invalid_argument("invalid certificate fingerprint");
        }
        digest[i] = static_cast<unsigned char>(value);
    }
    return digest;
}

sockaddr_in sessionAddress(const char *ip, std::uint16_t port)
{
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    if (::inet_pton(AF_INET, ip, &address.sin_addr) != 1)
    {
        throw std::invalid_argument("expected a numeric IPv4 address");
    }
    return address;
}

SessionSocket bindSessionSocket(sockaddr_in address)
{
    SessionSocket endpoint;
    endpoint.socket.reset(::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    checkSystem(endpoint.socket.get(), "socket");
    endpoint.address = address;
    checkSystem(::bind(endpoint.socket.get(),
                       reinterpret_cast<const sockaddr *>(&endpoint.address),
                       sizeof(endpoint.address)), "bind");
    socklen_t size = sizeof(endpoint.address);
    checkSystem(::getsockname(endpoint.socket.get(),
                              reinterpret_cast<sockaddr *>(&endpoint.address),
                              &size), "getsockname");
    return endpoint;
}

SessionKeys establishSession(SessionSocket local, const sockaddr_in &remote,
                             const SessionCredentials &credentials,
                             const char *ca_file, SessionRole role,
                             const std::function<bool()> &cancel)
{
    if (remote.sin_family != AF_INET || remote.sin_port == 0 || !local.socket)
    {
        throw std::invalid_argument("invalid DTLS session endpoint");
    }
    const bool responder = role == SessionRole::Responder;
    Peer peer = makePeer(local, remote, credentials, ca_file, responder);

    const auto deadline = Clock::now() + 10s;
    advance(peer);
    while (!peer.finished)
    {
        waitForPeer(peer.ssl.get(), local.socket.get(), peer.events, deadline, cancel);
        if (Clock::now() >= deadline) throw SessionTimeout("DTLS handshake timed out");
        advance(peer);
    }
    verifyPeer(peer);

    DirectionalKeys keys;
    deriveKeys(peer, keys);
    require(!equal(keys.initiator_to_responder, keys.responder_to_initiator),
            "the two directions derived identical keys");
    SessionKey outbound;
    SessionKey expected;
    SessionKey received;
    constexpr std::string_view label = "KryptaLink M5 v1 probe confirmation";
    deriveKey(responder ? keys.responder_to_initiator : keys.initiator_to_responder,
              outbound, label);
    deriveKey(responder ? keys.initiator_to_responder : keys.responder_to_initiator,
              expected, label);

    const auto proof_deadline = Clock::now() + 5s;
    if (!responder)
    {
        exchangeProof(peer.ssl.get(), local.socket.get(), outbound, true, proof_deadline, cancel);
    }
    exchangeProof(peer.ssl.get(), local.socket.get(), received, false, proof_deadline, cancel);
    require(equal(received, expected), "remote directional key confirmation mismatch");
    if (responder)
    {
        exchangeProof(peer.ssl.get(), local.socket.get(), outbound, true, proof_deadline, cancel);
    }
    if (responder)
    {
        return {std::move(keys.responder_to_initiator), std::move(keys.initiator_to_responder)};
    }
    return {std::move(keys.initiator_to_responder), std::move(keys.responder_to_initiator)};
}
} // namespace kryptalink
