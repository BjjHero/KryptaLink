#include "session_clock.hpp"

#include <cerrno>
#include <stdexcept>
#include <system_error>
#include <time.h>

namespace
{
enum class Mode { Native, Suspended, Failed };
Mode mode = Mode::Native;
clockid_t requested_clock = CLOCK_REALTIME;

void expect(bool value, const char *message)
{
    if (!value) throw std::runtime_error(message);
}
} // namespace

extern "C" int __real_clock_gettime(clockid_t clock, timespec *value) noexcept;
extern "C" int __wrap_clock_gettime(clockid_t clock, timespec *value) noexcept
{
    requested_clock = clock;
    if (mode == Mode::Failed && clock == CLOCK_BOOTTIME)
    {
        errno = EIO;
        return -1;
    }
    const int result = __real_clock_gettime(clock, value);
    if (result == 0 && clock == CLOCK_BOOTTIME && mode == Mode::Suspended)
        value->tv_sec += 3600;
    return result;
}

int main()
{
    using namespace std::chrono_literals;
    timespec before{}, after{};
    expect(__real_clock_gettime(CLOCK_BOOTTIME, &before) == 0, "native boot clock unavailable");
    const auto first = kryptalink::SessionClock::now();
    expect(requested_clock == CLOCK_BOOTTIME, "session clock did not select CLOCK_BOOTTIME");
    expect(__real_clock_gettime(CLOCK_BOOTTIME, &after) == 0, "native boot clock failed");
    expect(first.time_since_epoch() >= std::chrono::seconds(before.tv_sec) + std::chrono::nanoseconds(before.tv_nsec) &&
           first.time_since_epoch() <= std::chrono::seconds(after.tv_sec) + std::chrono::nanoseconds(after.tv_nsec),
           "session clock timestamp conversion is wrong");
    mode = Mode::Suspended;
    const auto resumed = kryptalink::SessionClock::now();
    expect(resumed >= first + 3600s, "session clock ignored simulated suspended time");
    expect(resumed >= first + 300s, "pre-suspend deadline survived a one-hour boot-clock advance");
    mode = Mode::Failed;
    bool failed_closed = false;
    try { static_cast<void>(kryptalink::SessionClock::now()); }
    catch (const std::system_error &error) { failed_closed = error.code().value() == EIO; }
    expect(failed_closed, "session clock silently fell back after a read failure");
}
