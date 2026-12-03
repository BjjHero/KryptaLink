#include "handshake_backoff.hpp"

#include <stdexcept>

int main()
{
    using namespace std::chrono_literals;
    kryptalink::HandshakeBackoff first, second;
    if (first.failed(0) != 1s || first.failed(500) != 2500ms ||
        second.failed(0) != 1s)
        throw std::runtime_error("retry delay or per-peer independence failed");
    for (unsigned attempt = 0; attempt < 100; ++attempt)
    {
        const auto delay = first.failed(1000);
        if (delay < 1s || delay > 60s)
            throw std::runtime_error("retry delay exceeded bounds");
    }
    if (first.failed(0) != 60s)
        throw std::runtime_error("persistent failure did not reach retry cap");
    first.succeeded();
    if (first.failed(1000) != 2s || second.failed(0) != 2s)
        throw std::runtime_error("success reset leaked into another peer");
}
