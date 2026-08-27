#include "udp_endpoint.hpp"
#include "udp_socket.hpp"

#include <exception>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>

namespace
{
void require(bool condition, const std::string &message)
{
    if (!condition)
    {
        throw std::runtime_error(message);
    }
}

void test_endpoint_defaults()
{
    const UdpEndpoint endpoint;

    require(endpoint.length == sizeof(sockaddr_in),
            "UDP endpoint must initialize its address length");
    require(endpoint.address.sin_family == 0,
            "UDP endpoint address must be zero-initialized");
}

void test_invalid_ipv4_address_is_rejected()
{
    UdpSocket socket;

    require(!socket.connect("not-an-ip-address", 51820),
            "UDP connect must reject an invalid IPv4 address");
}

void test_move_construction_transfers_socket_ownership()
{
    UdpSocket source;
    UdpSocket destination(std::move(source));

    require(destination.bind(0),
            "a move-constructed UDP socket must remain usable");
}

void test_move_assignment_transfers_socket_ownership()
{
    UdpSocket source;
    UdpSocket destination;

    destination = std::move(source);

    require(destination.bind(0),
            "a move-assigned UDP socket must remain usable");
}
} // namespace

int main()
{
    try
    {
        test_endpoint_defaults();
        test_invalid_ipv4_address_is_rejected();
        test_move_construction_transfers_socket_ownership();
        test_move_assignment_transfers_socket_ownership();
    }
    catch (const std::exception &error)
    {
        std::cerr << "Test failure: " << error.what() << '\n';
        return 1;
    }

    std::cout << "All KryptaLink baseline tests passed.\n";
    return 0;
}
