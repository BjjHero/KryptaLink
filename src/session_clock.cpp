#include "session_clock.hpp"

#include <cerrno>
#include <system_error>
#include <time.h>

namespace kryptalink
{
SessionClock::time_point SessionClock::now()
{
    timespec value{};
    if (::clock_gettime(CLOCK_BOOTTIME, &value) != 0)
    {
        throw std::system_error(errno, std::generic_category(), "read suspend-aware session clock");
    }
    return time_point(std::chrono::seconds(value.tv_sec) + std::chrono::nanoseconds(value.tv_nsec));
}
} // namespace kryptalink
