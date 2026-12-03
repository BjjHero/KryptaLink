#include "encrypted_data.hpp"
#include "peer_router.hpp"

#include <cstdlib>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size)
{
    using namespace kryptalink;
    SessionKeys first_keys, second_keys;
    first_keys.send.bytes.fill(1);
    first_keys.receive.bytes.fill(2);
    second_keys.send.bytes.fill(2);
    second_keys.receive.bytes.fill(1);
    EncryptedData first(7, std::move(first_keys)), second(7, std::move(second_keys));
    const std::span<const std::uint8_t> input(data, size);
    SessionKeys raw_keys;
    raw_keys.send.bytes.fill(2);
    raw_keys.receive.bytes.fill(1);
    EncryptedData raw_receiver(7, std::move(raw_keys));
    static_cast<void>(raw_receiver.open(input));
    if (size > 0 && size <= kMaxEncryptedPlaintext)
    {
        const auto wire = first.seal(input);
        const auto plain = second.open(wire);
        if (!plain || *plain != std::vector<std::uint8_t>(input.begin(), input.end()) || second.open(wire))
            std::abort();
        auto damaged = first.seal(input);
        damaged.back() ^= 1;
        if (second.open(damaged)) std::abort();
    }
    return 0;
}
