#pragma once

#include <cstdint>
#include <netinet/in.h>

/**
 * @brief Represents a UDP network endpoint.
 *
 * Stores the IPv4 address and port of a remote peer.
 */
struct UdpEndpoint
{
    sockaddr_in address{};
    socklen_t length{sizeof(sockaddr_in)};
};