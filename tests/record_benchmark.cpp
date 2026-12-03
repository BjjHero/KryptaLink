#include "encrypted_data.hpp"

#include <sys/resource.h>
#include <chrono>
#include <iostream>
#include <stdexcept>

int main()
{
    using namespace kryptalink;
    SessionKeys first_keys, second_keys;
    first_keys.send.bytes.fill(1);
    first_keys.receive.bytes.fill(2);
    second_keys.send.bytes.fill(2);
    second_keys.receive.bytes.fill(1);
    EncryptedData first(7, std::move(first_keys)), second(7, std::move(second_keys));
    constexpr std::uint64_t iterations = 100000;
    const std::vector<std::uint8_t> packet(1200, 0x45);
    const auto start = std::chrono::steady_clock::now();
    for (std::uint64_t index = 0; index < iterations; ++index)
    {
        const auto opened = second.open(first.seal(packet));
        if (!opened || *opened != packet) throw std::runtime_error("benchmark roundtrip failed");
    }
    const double seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    rusage usage{};
    if (::getrusage(RUSAGE_SELF, &usage) != 0) throw std::runtime_error("getrusage failed");
    std::cout << "{\"kind\":\"record_seal_open_microbenchmark\",\"iterations\":" << iterations
              << ",\"payload_bytes\":" << packet.size() << ",\"seconds\":" << seconds
              << ",\"payload_mbps\":" << static_cast<double>(iterations * packet.size() * 8) / seconds / 1e6
              << ",\"mean_seal_open_us\":" << seconds * 1e6 / static_cast<double>(iterations)
              << ",\"max_rss_kib\":" << usage.ru_maxrss << "}\n";
}
