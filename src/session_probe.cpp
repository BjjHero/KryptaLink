#include "secure_session.hpp"

#include <openssl/crypto.h>

#include <charconv>
#include <cstdint>
#include <future>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

namespace
{
using namespace kryptalink;

std::uint16_t parsePort(std::string_view port)
{
    unsigned number{};
    const auto result = std::from_chars(port.data(), port.data() + port.size(), number);
    if (result.ec != std::errc{} || result.ptr != port.data() + port.size() ||
        number == 0 || number > 65535)
    {
        throw std::invalid_argument("expected a UDP port from 1 to 65535");
    }
    return static_cast<std::uint16_t>(number);
}

bool equal(const SessionKey &left, const SessionKey &right)
{
    return CRYPTO_memcmp(left.bytes.data(), right.bytes.data(), left.bytes.size()) == 0;
}

SessionKeys runExchange(const char *ca, const SessionCredentials &initiator,
                        const SessionCredentials &responder)
{
    auto client_socket = bindSessionSocket(sessionAddress("127.0.0.1", 0));
    auto server_socket = bindSessionSocket(sessionAddress("127.0.0.1", 0));
    const auto client_address = client_socket.address;
    const auto server_address = server_socket.address;

    auto server = std::async(std::launch::async, [&] {
        return establishSession(std::move(server_socket), client_address, responder,
                                ca, SessionRole::Responder);
    });
    SessionKeys client;
    try
    {
        client = establishSession(std::move(client_socket), server_address, initiator,
                                  ca, SessionRole::Initiator);
    }
    catch (const std::exception &client_error)
    {
        try
        {
            static_cast<void>(server.get());
        }
        catch (const std::exception &server_error)
        {
            throw std::runtime_error(std::string("initiator: ") + client_error.what() +
                                     ", responder: " + server_error.what());
        }
        throw;
    }
    const auto server_keys = server.get();
    if (!equal(client.send, server_keys.receive) || !equal(client.receive, server_keys.send))
    {
        throw std::runtime_error("peers derived different directional keys");
    }
    return client;
}

void runNetworkPeer(int argc, char **argv)
{
    const std::string_view role = argv[2];
    if (role != "initiator" && role != "responder")
    {
        throw std::invalid_argument("expected initiator or responder");
    }
    auto local = bindSessionSocket(sessionAddress(argv[3], parsePort(argv[4])));
    const auto remote = sessionAddress(argv[5], parsePort(argv[6]));
    const SessionCredentials credentials{argv[8], argv[9], parseFingerprint(argv[10]), argc == 12 ? argv[11] : nullptr};
    static_cast<void>(establishSession(std::move(local), remote, credentials, argv[7],
                                      role == "responder" ? SessionRole::Responder
                                                          : SessionRole::Initiator));
    std::cout << "DTLS peer authenticated and directional key confirmed.\n";
}
} // namespace

int main(int argc, char **argv)
{
    const bool network_peer = (argc == 11 || argc == 12) && std::string_view(argv[1]) == "peer";
    if (argc != 8 && argc != 9 && !network_peer)
    {
        std::cerr << "Usage: kryptalink_session_probe <ca.pem> <initiator.pem> <initiator-key.pem>"
                     " <responder-fingerprint> <responder.pem> <responder-key.pem>"
                     " <initiator-fingerprint> [crl.pem]\n"
                     "       kryptalink_session_probe peer <initiator|responder> <local-ip>"
                     " <local-port> <peer-ip> <peer-port> <ca.pem> <cert.pem> <key.pem> <peer-pin> [crl.pem]\n";
        return 2;
    }
    try
    {
        if (network_peer)
        {
            runNetworkPeer(argc, argv);
            return 0;
        }
        const SessionCredentials initiator{argv[2], argv[3], parseFingerprint(argv[4]), argc == 9 ? argv[8] : nullptr};
        const SessionCredentials responder{argv[5], argv[6], parseFingerprint(argv[7]), argc == 9 ? argv[8] : nullptr};
        const auto first = runExchange(argv[1], initiator, responder);
        const auto second = runExchange(argv[1], initiator, responder);
        if (equal(first.send, second.send) || equal(first.receive, second.receive))
        {
            throw std::runtime_error("fresh exchange reused directional key material");
        }
        std::cout << "Mutual DTLS authentication and directional key checks passed.\n";
        return 0;
    }
    catch (const std::exception &error)
    {
        std::cerr << "Session probe failed: " << error.what() << '\n';
        return 1;
    }
}
