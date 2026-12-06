#include "encrypted_data.hpp"

#include <algorithm>
#include <cstdlib>
#include <iostream>

namespace
{
using namespace kryptalink;

void expect(bool success, const char *message)
{
    if (!success)
    {
        throw std::runtime_error(message);
    }
}

SessionKeys fixtureKeys(std::uint8_t send, std::uint8_t receive)
{
    SessionKeys keys;
    keys.send.bytes.fill(send);
    keys.receive.bytes.fill(receive);
    return keys;
}

void testProtection()
{
    constexpr std::uint64_t session_id = 7;
    EncryptedData first(session_id, fixtureKeys(1, 2));
    EncryptedData second(session_id, fixtureKeys(2, 1));
    const std::vector<std::uint8_t> packet{0x45, 0, 1, 2, 3, 4};
    const auto sealed = first.seal(packet);
    const auto frame = parseFrame(sealed);
    expect(frame.sequence == 1 && frame.message_type == MessageType::EncryptedData,
           "first outbound sequence or record type is wrong");
    expect(!std::equal(packet.begin(), packet.end(), frame.payload.begin()),
           "ciphertext equals plaintext");
    expect(!first.open(sealed), "sender accepted its own outbound record");

    auto damaged = sealed;
    damaged[kFrameHeaderSize] ^= 1;
    expect(!second.open(damaged), "accepted modified ciphertext");
    damaged = sealed;
    damaged.back() ^= 1;
    expect(!second.open(damaged), "accepted a modified tag");
    damaged.pop_back();
    expect(!second.open(damaged), "accepted a truncated record");
    damaged = sealed;
    damaged[15] ^= 1; // Change the session ID while leaving nonce and ciphertext intact.
    EncryptedData other_id(session_id ^ 1, fixtureKeys(2, 1));
    expect(!other_id.open(damaged), "session ID was not authenticated as associated data");
    auto forged = frame;
    forged.message_type = MessageType::Data;
    expect(!second.open(serializeFrame(forged)), "encrypted mode accepted a cleartext record type");
    forged.message_type = MessageType::EncryptedData;
    forged.sequence = 0;
    expect(!second.open(serializeFrame(forged)), "accepted reserved sequence zero");
    forged.sequence = kDataPacketLimit;
    expect(!second.open(serializeFrame(forged)), "accepted an unauthenticated forward jump");
    forged.sequence = kDataPacketLimit + 1;
    expect(!second.open(serializeFrame(forged)), "accepted a sequence above the session limit");
    expect(second.open(sealed) == packet, "valid record did not decrypt after invalid inputs");
    expect(!second.open(sealed), "duplicate record was delivered");
    expect(first.open(second.seal(packet)) == packet, "reverse direction did not decrypt");

    EncryptedData rotated(session_id, fixtureKeys(4, 3));
    EncryptedData rotated_peer(session_id, fixtureKeys(3, 4));
    expect(!rotated.open(sealed), "new session accepted a record encrypted under old keys");
    expect(rotated.open(rotated_peer.seal(packet)) == packet, "new session did not reset sequence state");
}

void testWindowAndLimits()
{
    EncryptedData sender(1, fixtureKeys(5, 6));
    EncryptedData receiver(1, fixtureKeys(6, 5));
    const std::vector<std::uint8_t> packet(kMaxEncryptedPlaintext, 0x45);
    const auto old = sender.seal(packet);
    const auto boundary = sender.seal(packet);
    std::vector<std::uint8_t> newest;
    for (int sequence = 3; sequence <= 65; ++sequence)
    {
        newest = sender.seal(packet);
    }
    expect(newest.size() == kMaxFrameSize, "maximum encrypted packet does not fit the frame");
    expect(receiver.open(newest) == packet, "a forward sequence gap was rejected");
    expect(!receiver.open(old), "accepted a sequence 64 positions behind");
    expect(receiver.open(boundary) == packet, "reordered packet inside the window was rejected");
    expect(!receiver.open(boundary), "accepted a reordered packet twice");

    try
    {
        static_cast<void>(sender.seal(std::vector<std::uint8_t>(kMaxEncryptedPlaintext + 1)));
        throw std::runtime_error("oversized plaintext was accepted");
    }
    catch (const std::invalid_argument &)
    {
    }
    expect(parseFrame(sender.seal(packet)).sequence == 66,
           "send sequence advanced for invalid plaintext");
}
} // namespace

int main(int argc, char **argv)
{
    try
    {
        testProtection();
        testWindowAndLimits();
        if (argc == 2 && std::string_view(argv[1]) == "--exhaustion")
        {
            EncryptedData sender(9, fixtureKeys(7, 8));
            const std::vector<std::uint8_t> packet{0x45};
            std::vector<std::uint8_t> last;
            for (std::uint64_t count = 0; count < kDataPacketLimit; ++count)
            {
                last = sender.seal(packet);
                if (count + 1 == kDataPacketLimit / 2)
                    expect(sender.rekeyRecommended(), "sender did not request proactive renewal");
            }
            expect(parseFrame(last).sequence == kDataPacketLimit, "last permitted sequence is wrong");
            for (unsigned attempt = 0; attempt < 2; ++attempt)
            {
                bool rejected = false;
                try { static_cast<void>(sender.seal(packet)); }
                catch (const std::overflow_error &) { rejected = true; }
                expect(rejected, "exhausted sender continued or reused a sequence");
            }
            EncryptedData replacement(9, fixtureKeys(9, 10));
            expect(parseFrame(replacement.seal(packet)).sequence == 1,
                   "fresh keys did not reset sequence allocation");
            std::cout << "Verified actual 2^24 packet exhaustion boundary\n";
        }
    }
    catch (const std::exception &error)
    {
        std::cerr << error.what() << '\n';
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
