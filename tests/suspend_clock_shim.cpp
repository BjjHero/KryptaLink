// Test-only LD_PRELOAD helper. Advances CLOCK_BOOTTIME in one selected peer.
// It is never installed or linked into the production executable.
#include <cerrno>
#include <charconv>
#include <cstdlib>
#include <dlfcn.h>
#include <fcntl.h>
#include <limits>
#include <string_view>
#include <time.h>
#include <unistd.h>

extern "C" int clock_gettime(clockid_t clock, timespec *value) noexcept
{
    using Reader = int (*)(clockid_t, timespec *);
    static const auto native = reinterpret_cast<Reader>(dlsym(RTLD_NEXT, "clock_gettime"));
    if (native == nullptr)
    {
        errno = ENOSYS;
        return -1;
    }
    const int result = native(clock, value);
    const char *path = std::getenv("KRYPTALINK_TEST_CLOCK_ADVANCE_FILE");
    if (result != 0 || clock != CLOCK_BOOTTIME || path == nullptr) return result;
    const int fd = ::open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    char bytes[32]{};
    const auto size = ::read(fd, bytes, sizeof(bytes));
    const int read_error = errno;
    ::close(fd);
    if (size <= 0)
    {
        errno = size < 0 ? read_error : EIO;
        return -1;
    }
    std::string_view text(bytes, static_cast<std::size_t>(size));
    if (text.back() == '\n') text.remove_suffix(1);
    unsigned offset{};
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), offset);
    if (parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size() || offset > 86400)
    {
        errno = EINVAL;
        return -1;
    }
    if (value->tv_sec > std::numeric_limits<time_t>::max() - static_cast<time_t>(offset))
    {
        errno = EOVERFLOW;
        return -1;
    }
    value->tv_sec += static_cast<time_t>(offset);
    return 0;
}
