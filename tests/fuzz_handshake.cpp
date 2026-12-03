#include "secure_session.hpp"

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <cstdlib>
#include <memory>

namespace
{
struct Context
{
    SSL_CTX *value = SSL_CTX_new(DTLS_server_method());
    Context()
    {
        // Disposable in-memory credentials; never written or used outside fuzzing.
        auto *key = EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", 2048);
        auto *certificate = X509_new();
        if (!value || !key || !certificate) std::abort();
        X509_set_version(certificate, 2);
        ASN1_INTEGER_set(X509_get_serialNumber(certificate), 1);
        X509_gmtime_adj(X509_getm_notBefore(certificate), 0);
        X509_gmtime_adj(X509_getm_notAfter(certificate), 86400);
        X509_set_pubkey(certificate, key);
        auto *name = X509_get_subject_name(certificate);
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
            reinterpret_cast<const unsigned char *>("KryptaLink fuzz fixture"), -1, -1, 0);
        X509_set_issuer_name(certificate, name);
        if (!X509_sign(certificate, key, EVP_sha256()) ||
            SSL_CTX_use_certificate(value, certificate) != 1 || SSL_CTX_use_PrivateKey(value, key) != 1 ||
            SSL_CTX_set_min_proto_version(value, DTLS1_2_VERSION) != 1 ||
            SSL_CTX_set_max_proto_version(value, DTLS1_2_VERSION) != 1 ||
            SSL_CTX_set_cipher_list(value, "ECDHE-RSA-AES128-GCM-SHA256") != 1 ||
            SSL_CTX_set1_groups_list(value, "X25519") != 1) std::abort();
        SSL_CTX_set_verify(value, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
        SSL_CTX_set_options(value, SSL_OP_NO_TICKET | SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_QUERY_MTU);
        SSL_CTX_set_session_cache_mode(value, SSL_SESS_CACHE_OFF);
        X509_free(certificate);
        EVP_PKEY_free(key);
    }
    ~Context() { SSL_CTX_free(value); }
};
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size)
{
    static Context context;
    if (size > 65535) return 0;
    // Also exercise the application's certificate-pin parser.
    try
    {
        static_cast<void>(kryptalink::parseFingerprint(
            std::string_view(reinterpret_cast<const char *>(data), size)));
    }
    catch (const std::invalid_argument &) {}
    auto *ssl = SSL_new(context.value);
    auto *input = BIO_new(BIO_s_mem());
    auto *output = BIO_new(BIO_s_mem());
    if (!ssl || !input || !output) std::abort();
    BIO_set_mem_eof_return(input, -1);
    if (size > 0 && BIO_write(input, data, static_cast<int>(size)) != static_cast<int>(size)) std::abort();
    SSL_set_bio(ssl, input, output);
    SSL_set_mtu(ssl, 1428);
    SSL_set_accept_state(ssl);
    static_cast<void>(SSL_do_handshake(ssl));
    SSL_free(ssl);
    ERR_clear_error();
    return 0;
}
