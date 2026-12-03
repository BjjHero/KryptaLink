#include "vpn_frame.hpp"
#include "ipv4_packet.hpp"

#include <cstdlib>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size)
{
    const std::span<const std::uint8_t> input(data, size);
    static_cast<void>(kryptalink::validateIpv4Packet(input));
    try
    {
        const auto frame = kryptalink::parseFrame(input);
        const auto encoded = kryptalink::serializeFrame(frame);
        if (kryptalink::parseFrame(encoded) != frame ||
            encoded != std::vector<std::uint8_t>(input.begin(), input.end())) std::abort();
    }
    catch (const kryptalink::FrameError &) {}
    return 0;
}
