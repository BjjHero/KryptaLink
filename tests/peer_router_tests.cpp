#include "peer_router.hpp"

#include <iostream>
#include <stdexcept>

namespace
{
using namespace kryptalink;
using namespace std::chrono_literals;

void expect(bool value, const char *message)
{
    if (!value) throw std::runtime_error(message);
}

SessionKeys keys(std::uint8_t send, std::uint8_t receive)
{
    SessionKeys result;
    result.send.bytes.fill(send);
    result.receive.bytes.fill(receive);
    return result;
}

std::vector<std::uint8_t> packet(Ipv4Address source, Ipv4Address destination)
{
    std::vector<std::uint8_t> result(24, 0);
    result[0] = 0x45;
    result[3] = 24;
    result[8] = 64;
    result[9] = 17;
    for (unsigned index = 0; index < 4; ++index)
    {
        result[12 + index] = static_cast<std::uint8_t>(source >> (24 - 8 * index));
        result[16 + index] = static_cast<std::uint8_t>(destination >> (24 - 8 * index));
    }
    return result;
}

void testIsolation()
{
    const auto local = parseIpv4Address("10.77.0.1");
    const auto a = parseIpv4Address("10.77.0.2");
    const auto b = parseIpv4Address("10.77.0.3");
    const auto now = PeerRouter::Clock::now();
    PeerRouter router(local, {{a, 11}, {b, 12}}, 5s);
    expect(!router.seal(packet(local, a), now), "inactive peer accepted outbound traffic");
    router.install(0, keys(1, 2), now);
    router.install(1, keys(3, 4), now);
    EncryptedData first(11, keys(2, 1)), second(12, keys(4, 3));
    const auto to_a = router.seal(packet(local, a), now);
    const auto to_b = router.seal(packet(local, b), now);
    expect(to_a && to_a->peer == 0 && first.open(to_a->wire) == packet(local, a), "route A failed");
    expect(to_b && to_b->peer == 1 && second.open(to_b->wire) == packet(local, b), "route B failed");
    expect(!first.open(to_b->wire) && !second.open(to_a->wire), "cross-peer outbound delivery");
    const auto a_first = first.seal(packet(a, local));
    const auto b_first = second.seal(packet(b, local));
    expect(!router.open(1, a_first, now), "A's ciphertext accepted on B's endpoint");
    expect(router.open(0, a_first, now) == packet(a, local), "A inbound failed");
    expect(router.open(1, b_first, now) == packet(b, local), "B sequence 1 collided with A");
    expect(!router.open(0, a_first, now) && !router.open(1, b_first, now), "peer replay accepted");
    expect(!router.open(0, first.seal(packet(b, local)), now), "authenticated A spoofed B's source");
    expect(!router.open(0, first.seal(packet(a, b)), now), "A injected traffic directly to B");
    expect(!router.seal(packet(a, b), now), "hub forwarded a spoofed local source");
    expect(!router.seal(packet(local, parseIpv4Address("10.77.0.99")), now), "unknown route accepted");
    expect(!router.seal(std::vector<std::uint8_t>{}, now), "empty IPv4 packet accepted");
    auto tampered = first.seal(packet(a, local));
    tampered.back() ^= 1;
    expect(!router.open(0, tampered, now + 4s), "modified record accepted");
    expect(!router.active(0, now + 5s), "invalid traffic prolonged a session");
    expect(!router.open(0, first.seal(packet(a, local)), now + 5s), "expired session accepted data");
    expect(!router.active(1, now + 5s), "inactive B did not expire independently");
    router.install(0, keys(5, 6), now + 6s);
    EncryptedData replacement(11, keys(6, 5));
    expect(!router.open(0, a_first, now + 6s), "reconnected A accepted an old key");
    expect(router.open(0, replacement.seal(packet(a, local)), now + 6s) == packet(a, local),
           "fresh A sequence state did not reset");
    expect(router.active(0, now + 10s) && !router.active(1, now + 10s), "A reconnect activated B");
    router.retire(0);
    expect(!router.active(0, now + 10s), "explicit retirement retained keys");
}

void testActiveReplacement()
{
    const auto local = parseIpv4Address("10.77.0.1");
    const auto a = parseIpv4Address("10.77.0.2");
    const auto b = parseIpv4Address("10.77.0.3");
    const auto now = PeerRouter::Clock::now();
    PeerRouter router(local, {{a, 11}, {b, 12}}, 60s);
    router.install(0, keys(1, 2), now);
    router.install(1, keys(3, 4), now);
    EncryptedData old_peer(11, keys(2, 1)), other_peer(12, keys(4, 3));
    const auto old_record = old_peer.seal(packet(a, local));
    expect(router.active(0, now + 1s), "replacement test session expired early");
    router.install(0, keys(5, 6), now + 1s);
    EncryptedData renewed_peer(11, keys(6, 5));
    expect(!router.open(0, old_record, now + 1s), "active replacement accepted old key material");
    const auto new_record = renewed_peer.seal(packet(a, local));
    expect(router.open(0, new_record, now + 1s) == packet(a, local), "new active-session keys failed");
    expect(!router.open(0, new_record, now + 1s), "renewed session accepted replay");
    expect(router.open(1, other_peer.seal(packet(b, local)), now + 1s) == packet(b, local),
           "renewing A changed B's keys or replay state");
}

void testHardLifetime()
{
    const auto local = parseIpv4Address("10.77.0.1");
    const auto a = parseIpv4Address("10.77.0.2");
    const auto now = PeerRouter::Clock::now();
    PeerRouter router(local, {{a, 11}}, 60s, 5s);
    router.install(0, keys(1, 2), now);
    EncryptedData peer(11, keys(2, 1));
    for (unsigned second = 0; second < 5; ++second)
    {
        const auto time = now + std::chrono::seconds(second);
        expect(router.seal(packet(local, a), time).has_value(), "active outbound traffic failed");
        expect(router.open(0, peer.seal(packet(a, local)), time).has_value(), "active inbound traffic failed");
    }
    expect(!router.seal(packet(local, a), now + 5s), "traffic extended hard sending lifetime");
    expect(!router.open(0, peer.seal(packet(a, local)), now + 5s), "traffic extended hard receiving lifetime");
    router.install(0, keys(3, 4), now + 6s, now);
    expect(!router.active(0, now + 6s), "delayed handshake bypassed original authentication deadline");
    router.install(0, keys(5, 6), now + 7s);
    bool future_rejected = false;
    try { router.install(0, keys(7, 8), now + 7s, now + 8s); }
    catch (const std::invalid_argument &) { future_rejected = true; }
    expect(future_rejected, "future authentication start was accepted");
    expect(router.active(0, now + 11s) && !router.active(0, now + 12s), "fresh authentication lifetime is wrong");
}

void testValidation()
{
    const auto local = parseIpv4Address("10.77.0.1");
    const auto a = parseIpv4Address("10.77.0.2");
    for (const auto &routes : std::vector<std::vector<PeerRoute>>{
        {}, {{local, 1}}, {{a, 0}}, {{a, 1}, {a, 2}}, {{a, 1}, {a + 1, 1}},
        std::vector<PeerRoute>(33, {a, 1})})
    {
        bool rejected = false;
        try { PeerRouter router(local, routes, 5s); }
        catch (const std::invalid_argument &) { rejected = true; }
        expect(rejected, "invalid route table accepted");
    }
    for (const auto *text : {"0.0.0.0", "127.0.0.1", "224.0.0.1", "255.255.255.255", "host.test"})
    {
        bool rejected = false;
        try { static_cast<void>(parseIpv4Address(text)); }
        catch (const std::invalid_argument &) { rejected = true; }
        expect(rejected, "invalid tunnel address accepted");
    }
}
} // namespace

int main()
{
    try
    {
        testIsolation();
        testActiveReplacement();
        testHardLifetime();
        testValidation();
        std::cout << "Peer routing, spoof rejection, expiry and reconnect tests passed\n";
        return 0;
    }
    catch (const std::exception &error)
    {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
