#pragma once

#include <algorithm>
#include <chrono>

namespace kryptalink
{
class HandshakeBackoff
{
public:
    // Jitter is supplied by the scheduler. It is not cryptographic material.
    std::chrono::milliseconds failed(unsigned jitter_ms)
    {
        const auto delay = std::min(std::chrono::milliseconds(60000),
            std::chrono::milliseconds(m_seconds * 1000 + std::min(jitter_ms, 1000U)));
        m_seconds = std::min(m_seconds * 2, 60U);
        return delay;
    }

    void succeeded() noexcept { m_seconds = 1; }

private:
    unsigned m_seconds{1};
};
} // namespace kryptalink
