#pragma once

#include <unistd.h>

#include <utility>

/**
 * @brief Move-only owner of a POSIX file descriptor.
 *
 * The descriptor is closed exactly once when the owner is destroyed, reset,
 * or replaced through move assignment. A negative descriptor represents an
 * empty owner.
 */
class UniqueFd
{
public:
    UniqueFd() noexcept = default;

    explicit UniqueFd(int descriptor) noexcept
        : m_descriptor(descriptor)
    {
    }

    ~UniqueFd()
    {
        reset();
    }

    UniqueFd(const UniqueFd &) = delete;
    UniqueFd &operator=(const UniqueFd &) = delete;

    UniqueFd(UniqueFd &&other) noexcept
        : m_descriptor(other.release())
    {
    }

    UniqueFd &operator=(UniqueFd &&other) noexcept
    {
        if (this != &other)
        {
            reset(other.release());
        }

        return *this;
    }

    [[nodiscard]] int get() const noexcept
    {
        return m_descriptor;
    }

    [[nodiscard]] explicit operator bool() const noexcept
    {
        return m_descriptor >= 0;
    }

    [[nodiscard]] int release() noexcept
    {
        return std::exchange(m_descriptor, -1);
    }

    void reset(int descriptor = -1) noexcept
    {
        if (descriptor == m_descriptor)
        {
            return;
        }

        const int previous = std::exchange(m_descriptor, descriptor);

        if (previous >= 0)
        {
            // Retrying close() after EINTR can accidentally close a descriptor
            // that another thread has already reused, so destruction is best
            // effort and intentionally does not retry.
            static_cast<void>(::close(previous));
        }
    }

private:
    int m_descriptor{-1};
};
