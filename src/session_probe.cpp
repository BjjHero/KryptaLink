#include "unique_fd.hpp"

#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/kdf.h>
#include <openssl/ssl.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>

namespace
{
using Bytes = std::array<unsigned char, 32>;
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

template <typename T, auto Free>
using OpenSslPtr = std::unique_ptr<T, decltype(Free)>;

struct Secret
{
    Bytes bytes{};

    Secret() = default;
    Secret(const Secret &) = delete;
    Secret &operator=(const Secret &) = delete;
    ~Secret() { OPENSSL_cleanse(bytes.data(), bytes.size()); }
};

struct DirectionalKeys
{
    Secret initiator_to_responder;
    Secret responder_to_initiator;
};

struct PeerConfig
{
    const char *certificate;
    const char *private_key;
    Bytes expected_peer;
};

struct Endpoint
{
    UniqueFd socket;
    sockaddr_in address{};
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

Bytes parseFingerprint(std::string_view hex)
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

sockaddr_in ipv4Address(const char *ip, std::string_view port)
{
    unsigned number{};
    const auto parsed = std::from_chars(port.data(), port.data() + port.size(), number);
    if (parsed.ec != std::errc{} || parsed.ptr != port.data() + port.size() ||
        number == 0 || number > 65535)
    {
        throw std::invalid_argument("expected a UDP port from 1 to 65535");
    }
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(static_cast<unsigned short>(number));
    if (::inet_pton(AF_INET, ip, &address.sin_addr) != 1)
    {
        throw std::invalid_argument("expected a numeric IPv4 address");
    }
    return address;
}

Endpoint bindEndpoint(sockaddr_in address)
{
    Endpoint endpoint;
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

Endpoint bindLoopback()
{
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return bindEndpoint(address);
}

Peer makePeer(const Endpoint &local, const sockaddr_in &remote, const PeerConfig &config,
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
    const int result = SSL_do_handshake(peer.ssl.get());
    if (result == 1)
    {
        peer.finished = true;
        return;
    }
    const int error = SSL_get_error(peer.ssl.get(), result);
    require(error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE, "DTLS handshake failed");
    peer.events = error == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT;
}

std::chrono::milliseconds nextWait(SSL *ssl, Clock::time_point deadline)
{
    const auto remaining = deadline - Clock::now();
    require(remaining > Clock::duration::zero(), "DTLS operation timed out");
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

void waitForPeer(SSL *ssl, int fd, short events, Clock::time_point deadline)
{
    pollfd socket{fd, events, 0};
    const int ready = ::poll(&socket, 1, static_cast<int>(nextWait(ssl, deadline).count()));
    if (ready < 0 && errno == EINTR)
    {
        return;
    }
    checkSystem(ready, "poll");
    ERR_clear_error();
    require(DTLSv1_handle_timeout(ssl) >= 0, "DTLS retransmission failed");
}

void handshake(Peer &initiator, int initiator_fd, Peer &responder, int responder_fd)
{
    const auto deadline = Clock::now() + 10s;
    advance(responder);
    advance(initiator);
    while (!initiator.finished || !responder.finished)
    {
        const auto wait = initiator.finished ? nextWait(responder.ssl.get(), deadline)
                          : responder.finished ? nextWait(initiator.ssl.get(), deadline)
                          : std::min(nextWait(initiator.ssl.get(), deadline),
                                     nextWait(responder.ssl.get(), deadline));
        std::array<pollfd, 2> sockets{{
            {initiator.finished ? -1 : initiator_fd, initiator.events, 0},
            {responder.finished ? -1 : responder_fd, responder.events, 0},
        }};
        const int ready = ::poll(sockets.data(), sockets.size(), static_cast<int>(wait.count()));
        if (ready < 0 && errno == EINTR)
        {
            continue;
        }
        checkSystem(ready, "poll");
        const std::array<Peer *, 2> peers{&initiator, &responder};
        for (std::size_t i = 0; i < peers.size(); ++i)
        {
            Peer &peer = *peers[i];
            if (peer.finished)
            {
                continue;
            }
            ERR_clear_error();
            require(DTLSv1_handle_timeout(peer.ssl.get()) >= 0, "DTLS retransmission failed");
            if (sockets[i].revents != 0)
            {
                advance(peer);
            }
        }
    }
}

void verifyPeer(const Peer &peer)
{
    SSL *ssl = peer.ssl.get();
    require(SSL_get_verify_result(ssl) == X509_V_OK, "certificate validation failed");
    require(SSL_version(ssl) == DTLS1_2_VERSION && SSL_get_negotiated_group(ssl) == NID_X25519 &&
            SSL_get_extms_support(ssl) == 1 && SSL_session_reused(ssl) == 0,
            "expected fresh DTLS 1.2 session with X25519 and Extended Master Secret");

    X509 *certificate = SSL_get0_peer_certificate(ssl);
    Bytes fingerprint{};
    unsigned length{};
    require(certificate != nullptr &&
            X509_digest(certificate, EVP_sha256(), fingerprint.data(), &length) == 1 &&
            length == fingerprint.size(), "read peer certificate fingerprint");
    require(CRYPTO_memcmp(fingerprint.data(), peer.expected_peer.data(), fingerprint.size()) == 0,
            "peer certificate fingerprint mismatch");
}

void deriveKey(Secret &seed, Secret &output, std::string_view label)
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
    Secret seed;
    require(SSL_export_keying_material(peer.ssl.get(), seed.bytes.data(), seed.bytes.size(),
                                       label.data(), label.size(), nullptr, 0, 0) == 1,
            "export DTLS session seed");
    deriveKey(seed, keys.initiator_to_responder, "KryptaLink M5 v1 initiator to responder");
    deriveKey(seed, keys.responder_to_initiator, "KryptaLink M5 v1 responder to initiator");
}

bool equal(const Secret &left, const Secret &right)
{
    return CRYPTO_memcmp(left.bytes.data(), right.bytes.data(), left.bytes.size()) == 0;
}

void runExchange(const char *ca_file, const PeerConfig &initiator_config,
                 const PeerConfig &responder_config, DirectionalKeys &keys)
{
    const Endpoint initiator_socket = bindLoopback();
    const Endpoint responder_socket = bindLoopback();
    Peer initiator = makePeer(initiator_socket, responder_socket.address,
                              initiator_config, ca_file, false);
    Peer responder = makePeer(responder_socket, initiator_socket.address,
                              responder_config, ca_file, true);

    handshake(initiator, initiator_socket.socket.get(), responder, responder_socket.socket.get());
    verifyPeer(initiator);
    verifyPeer(responder);
    deriveKeys(initiator, keys);
    DirectionalKeys responder_keys;
    deriveKeys(responder, responder_keys);
    require(equal(keys.initiator_to_responder, responder_keys.initiator_to_responder) &&
            equal(keys.responder_to_initiator, responder_keys.responder_to_initiator),
            "peers derived different directional keys");
    require(!equal(keys.initiator_to_responder, keys.responder_to_initiator),
            "the two directions derived identical keys");
}

void exchangeProof(SSL *ssl, int fd, Secret &proof, bool write, Clock::time_point deadline)
{
    while (true)
    {
        require(Clock::now() < deadline, "DTLS confirmation timed out");
        ERR_clear_error();
        std::size_t transferred{};
        const int result = write
            ? SSL_write_ex(ssl, proof.bytes.data(), proof.bytes.size(), &transferred)
            : SSL_read_ex(ssl, proof.bytes.data(), proof.bytes.size(), &transferred);
        if (result == 1)
        {
            require(transferred == proof.bytes.size(), "invalid DTLS confirmation length");
            return;
        }
        const int error = SSL_get_error(ssl, result);
        require(error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE,
                "DTLS confirmation failed");
        waitForPeer(ssl, fd, error == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT, deadline);
    }
}

void runNetworkPeer(char **argv)
{
    const std::string_view role = argv[2];
    require(role == "initiator" || role == "responder", "expected initiator or responder");
    const bool responder = role == "responder";
    const Endpoint local = bindEndpoint(ipv4Address(argv[3], argv[4]));
    const auto remote = ipv4Address(argv[5], argv[6]);
    const PeerConfig config{argv[8], argv[9], parseFingerprint(argv[10])};
    Peer peer = makePeer(local, remote, config, argv[7], responder);

    const auto deadline = Clock::now() + 10s;
    advance(peer);
    while (!peer.finished)
    {
        waitForPeer(peer.ssl.get(), local.socket.get(), peer.events, deadline);
        require(Clock::now() < deadline, "DTLS handshake timed out");
        advance(peer);
    }
    verifyPeer(peer);

    DirectionalKeys keys;
    deriveKeys(peer, keys);
    require(!equal(keys.initiator_to_responder, keys.responder_to_initiator),
            "the two directions derived identical keys");
    Secret outbound;
    Secret expected;
    Secret received;
    constexpr std::string_view label = "KryptaLink M5 v1 probe confirmation";
    deriveKey(responder ? keys.responder_to_initiator : keys.initiator_to_responder,
              outbound, label);
    deriveKey(responder ? keys.initiator_to_responder : keys.responder_to_initiator,
              expected, label);

    const auto proof_deadline = Clock::now() + 5s;
    if (!responder)
    {
        exchangeProof(peer.ssl.get(), local.socket.get(), outbound, true, proof_deadline);
    }
    exchangeProof(peer.ssl.get(), local.socket.get(), received, false, proof_deadline);
    require(equal(received, expected), "remote directional key confirmation mismatch");
    if (responder)
    {
        exchangeProof(peer.ssl.get(), local.socket.get(), outbound, true, proof_deadline);
    }
    std::cout << "DTLS peer authenticated and directional key confirmed.\n";
}
} // namespace

int main(int argc, char **argv)
{
    const bool network_peer = argc == 11 && std::string_view(argv[1]) == "peer";
    if (argc != 8 && !network_peer)
    {
        std::cerr << "Usage: kryptalink_session_probe <ca.pem> <initiator.pem> <initiator-key.pem>"
                     " <responder-fingerprint> <responder.pem> <responder-key.pem>"
                     " <initiator-fingerprint>\n"
                     "       kryptalink_session_probe peer <initiator|responder> <local-ip>"
                     " <local-port> <peer-ip> <peer-port> <ca.pem> <cert.pem> <key.pem> <peer-pin>\n";
        return 2;
    }
    try
    {
        if (network_peer)
        {
            runNetworkPeer(argv);
            return 0;
        }
        const PeerConfig initiator{argv[2], argv[3], parseFingerprint(argv[4])};
        const PeerConfig responder{argv[5], argv[6], parseFingerprint(argv[7])};
        DirectionalKeys first;
        DirectionalKeys second;
        runExchange(argv[1], initiator, responder, first);
        runExchange(argv[1], initiator, responder, second);
        require(!equal(first.initiator_to_responder, second.initiator_to_responder) &&
                !equal(first.responder_to_initiator, second.responder_to_initiator),
                "fresh exchange reused directional key material");
        std::cout << "Mutual DTLS authentication and directional key checks passed.\n";
        return 0;
    }
    catch (const std::exception &error)
    {
        std::cerr << "Session probe failed: " << error.what() << '\n';
        return 1;
    }
}
