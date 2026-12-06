#pragma once

#include <chrono>

namespace kryptalink
{
// Linux CLOCK_BOOTTIME is monotonic and includes time spent suspended.
// Failure to read it is fatal rather than falling back to a weaker deadline.
struct SessionClock
{
    using duration = std::chrono::nanoseconds;
    using rep = duration::rep;
    using period = duration::period;
    using time_point = std::chrono::time_point<SessionClock>;
    static constexpr bool is_steady = true;

    [[nodiscard]] static time_point now();
};
} // namespace kryptalink
