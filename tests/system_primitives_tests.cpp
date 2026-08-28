#include "tun.hpp"
#include "udp_endpoint.hpp"
#include "udp_socket.hpp"
#include "unique_fd.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/if.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <string>
#include <system_error>
#include <type_traits>
#include <utility>

static_assert(!std::is_copy_constructible_v<UniqueFd>);
static_assert(!std::is_copy_assignable_v<UniqueFd>);
static_assert(std::is_nothrow_move_constructible_v<UniqueFd>);
static_assert(std::is_nothrow_move_assignable_v<UniqueFd>);

static_assert(!std::is_copy_constructible_v<TunDevice>);
static_assert(!std::is_copy_assignable_v<TunDevice>);
static_assert(std::is_nothrow_move_constructible_v<TunDevice>);
static_assert(std::is_nothrow_move_assignable_v<TunDevice>);

namespace
{
void require(bool condition, const std::string &message)
{
    if (!condition)
    {
        throw std::runtime_error(message);
    }
}

template <typename Exception, typename Function>
void requireThrows(Function &&function, const std::string &message)
{
    try
    {
        std::forward<Function>(function)();
    }
    catch (const Exception &)
    {
        return;
    }

    throw std::runtime_error(message);
}

[[nodiscard]] bool isClosed(int descriptor)
{
    errno = 0;
    return ::fcntl(descriptor, F_GETFD) == -1 && errno == EBADF;
}

void test_unique_fd_closes_on_destruction()
{
    int descriptors[2]{};
    require(::pipe(descriptors) == 0, "test pipe creation must succeed");

    const int observed = descriptors[0];
    UniqueFd writer(descriptors[1]);

    {
        UniqueFd reader(observed);
        require(static_cast<bool>(reader), "owned descriptor must be valid");
    }

    require(isClosed(observed), "UniqueFd must close its descriptor");
}

void test_unique_fd_move_assignment_closes_replaced_descriptor()
{
    int first[2]{};
    int second[2]{};
    require(::pipe(first) == 0, "first test pipe creation must succeed");
    require(::pipe(second) == 0, "second test pipe creation must succeed");

    UniqueFd first_writer(first[1]);
    UniqueFd second_writer(second[1]);
    UniqueFd source(first[0]);
    UniqueFd destination(second[0]);
    const int replaced = destination.get();

    destination = std::move(source);

    require(!source, "a moved-from UniqueFd must be empty");
    require(destination.get() == first[0],
            "move assignment must transfer the source descriptor");
    require(isClosed(replaced),
            "move assignment must close the replaced descriptor");
}

void test_unique_fd_release_transfers_responsibility()
{
    int descriptors[2]{};
    require(::pipe(descriptors) == 0, "test pipe creation must succeed");

    UniqueFd writer(descriptors[1]);
    UniqueFd owner(descriptors[0]);
    const int released = owner.release();

    require(!owner, "release must empty the UniqueFd");
    require(!isClosed(released), "release must not close the descriptor");

    static_cast<void>(::close(released));
}

void test_unique_fd_self_reset_preserves_descriptor()
{
    int descriptors[2]{};
    require(::pipe(descriptors) == 0, "test pipe creation must succeed");

    UniqueFd writer(descriptors[1]);
    UniqueFd owner(descriptors[0]);
    owner.reset(owner.get());

    require(static_cast<bool>(owner),
            "resetting to the owned descriptor must preserve ownership");
    require(!isClosed(owner.get()),
            "resetting to the owned descriptor must not close it");
}

void test_tun_name_validation_precedes_privileged_operations()
{
    TunDevice empty_name("");
    requireThrows<std::invalid_argument>(
        [&empty_name] { empty_name.create(); },
        "an empty TUN name must be rejected");

    TunDevice oversized_name(std::string(IFNAMSIZ, 'x'));
    requireThrows<std::invalid_argument>(
        [&oversized_name] { oversized_name.create(); },
        "an oversized TUN name must be rejected");
}

void test_endpoint_defaults()
{
    const UdpEndpoint endpoint;

    require(endpoint.length == sizeof(sockaddr_in),
            "UDP endpoint must initialize its address length");
    require(endpoint.address.sin_family == 0,
            "UDP endpoint address must be zero-initialized");
}

void test_udp_validation_and_timeout_configuration()
{
    UdpSocket socket;

    requireThrows<std::invalid_argument>(
        [&socket] { socket.connect("not-an-ip-address", 51820); },
        "UDP connect must reject an invalid IPv4 address");
    requireThrows<std::invalid_argument>(
        [&socket] { socket.setReceiveTimeout(std::chrono::milliseconds(-1)); },
        "UDP receive timeout must reject negative durations");

    socket.setReceiveTimeout(std::chrono::milliseconds(50));
}

void test_udp_receive_timeout_is_reported()
{
    UdpSocket socket;
    socket.bind(0);
    socket.setReceiveTimeout(std::chrono::milliseconds(25));

    std::array<std::uint8_t, 1> buffer{};

    try
    {
        static_cast<void>(socket.receive(buffer.data(), buffer.size()));
    }
    catch (const std::system_error &error)
    {
        require(
            error.code().value() == EAGAIN ||
                error.code().value() == EWOULDBLOCK,
            "UDP timeout must preserve the operating system error code");
        return;
    }

    throw std::runtime_error("UDP receive must report an expired timeout");
}

void test_udp_move_operations_preserve_ownership()
{
    UdpSocket source;
    const int source_descriptor = source.fd();
    UdpSocket moved(std::move(source));

    require(source.fd() == -1, "a moved-from UDP socket must be empty");
    require(moved.fd() == source_descriptor,
            "move construction must transfer UDP descriptor ownership");

    UdpSocket destination;
    const int replaced_descriptor = destination.fd();
    destination = std::move(moved);

    require(moved.fd() == -1,
            "a move-assigned UDP source must be empty");
    require(destination.fd() == source_descriptor,
            "move assignment must transfer UDP descriptor ownership");
    require(isClosed(replaced_descriptor),
            "UDP move assignment must close the replaced descriptor");
}

void test_udp_loopback_datagram()
{
    UdpSocket receiver;
    receiver.bind(0);
    receiver.setReceiveTimeout(std::chrono::seconds(1));

    UdpEndpoint receiver_endpoint = receiver.localEndpoint();
    require(ntohs(receiver_endpoint.address.sin_port) != 0,
            "binding port zero must allocate a local UDP port");
    receiver_endpoint.address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    UdpSocket sender;
    const std::array<std::uint8_t, 6> payload{'k', 'r', 'y', 'p', 't', 'a'};
    const std::size_t sent = sender.sendTo(
        payload.data(), payload.size(), receiver_endpoint);

    require(sent == payload.size(), "UDP loopback send must be complete");

    std::array<std::uint8_t, 64> buffer{};
    UdpEndpoint source_endpoint;
    const DatagramRead received = receiver.receiveFrom(
        buffer.data(), buffer.size(), source_endpoint);

    require(received.datagram_size == payload.size(),
            "UDP loopback receive must preserve payload length");
    require(!received.truncated,
            "UDP loopback receive must report a complete datagram");
    require(std::equal(payload.begin(), payload.end(), buffer.begin()),
            "UDP loopback receive must preserve payload bytes");
    require(source_endpoint.address.sin_family == AF_INET,
            "UDP receive must report an IPv4 source endpoint");
}

void test_udp_reports_truncated_datagram_size()
{
    UdpSocket receiver;
    receiver.bind(0);
    receiver.setReceiveTimeout(std::chrono::seconds(1));

    UdpEndpoint receiver_endpoint = receiver.localEndpoint();
    receiver_endpoint.address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    UdpSocket sender;
    const std::array<std::uint8_t, 16> payload{};
    const std::size_t sent = sender.sendTo(
        payload.data(), payload.size(), receiver_endpoint);
    require(sent == payload.size(), "oversized test datagram must be sent");

    std::array<std::uint8_t, 4> buffer{};
    UdpEndpoint source_endpoint;
    const DatagramRead received = receiver.receiveFrom(
        buffer.data(), buffer.size(), source_endpoint);

    require(received.truncated,
            "a datagram larger than the buffer must report truncation");
    require(received.datagram_size == payload.size(),
            "a truncated read must preserve the full datagram size");
}
} // namespace

int main()
{
    try
    {
        test_unique_fd_closes_on_destruction();
        test_unique_fd_move_assignment_closes_replaced_descriptor();
        test_unique_fd_release_transfers_responsibility();
        test_unique_fd_self_reset_preserves_descriptor();
        test_tun_name_validation_precedes_privileged_operations();
        test_endpoint_defaults();
        test_udp_validation_and_timeout_configuration();
        test_udp_receive_timeout_is_reported();
        test_udp_move_operations_preserve_ownership();
        test_udp_loopback_datagram();
        test_udp_reports_truncated_datagram_size();
    }
    catch (const std::exception &error)
    {
        std::cerr << "Test failure: " << error.what() << '\n';
        return 1;
    }

    std::cout << "All KryptaLink system primitive tests passed.\n";
    return 0;
}
