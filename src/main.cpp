#include <chrono>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>

#include <arpa/inet.h>

#include "udp_socket.hpp"
#include "udp_endpoint.hpp"

constexpr uint16_t VPN_PORT = 51820;

int main(int argc, char *argv[])
{
    if (argc < 2)
    {
        std::cout << "Usage:\n";
        std::cout << "  " << argv[0] << " server\n";
        std::cout << "  " << argv[0] << " client <server-ip>\n";
        return EXIT_FAILURE;
    }

    std::string mode = argv[1];

    try
    {
        //------------------------------------------------------------
        // Server
        //------------------------------------------------------------
        if (mode == "server")
        {
            UdpSocket socket;
            socket.bind(VPN_PORT);

            std::cout << "Listening on UDP port "
                      << VPN_PORT
                      << "...\n";

            uint8_t buffer[2048]{};

            while (true)
            {
                UdpEndpoint sender;

                const std::size_t received =
                    socket.receiveFrom(buffer,
                                       sizeof(buffer),
                                       sender);

                if (received == 0)
                    continue;

                char ip[INET_ADDRSTRLEN];

                inet_ntop(AF_INET,
                          &sender.address.sin_addr,
                          ip,
                          sizeof(ip));

                std::cout
                    << "\nReceived "
                    << received
                    << " bytes from "
                    << ip
                    << ":"
                    << ntohs(sender.address.sin_port)
                    << '\n';

                std::cout
                    << "Payload: "
                    << std::string(
                           reinterpret_cast<char *>(buffer),
                           static_cast<std::size_t>(received))
                    << "\n";

                // Echo the packet back to the sender.
                const std::size_t echoed = socket.sendTo(
                    buffer,
                    received,
                    sender);

                if (echoed != received)
                {
                    throw std::runtime_error(
                        "UDP socket sent a partial datagram");
                }
            }
        }

        //------------------------------------------------------------
        // Client
        //------------------------------------------------------------
        else if (mode == "client")
        {
            if (argc < 3)
            {
                std::cerr << "Missing server IP address.\n";
                return EXIT_FAILURE;
            }

            UdpSocket socket;
            socket.setReceiveTimeout(std::chrono::seconds(5));

            UdpEndpoint server;

            server.address.sin_family = AF_INET;
            server.address.sin_port = htons(VPN_PORT);

            if (inet_pton(AF_INET,
                          argv[2],
                          &server.address.sin_addr) != 1)
            {
                std::cerr << "Invalid IP address.\n";
                return EXIT_FAILURE;
            }

            const std::string message =
                "Hello from KryptaLink!";

            const std::size_t sent = socket.sendTo(
                reinterpret_cast<const uint8_t *>(message.data()),
                message.size(),
                server);

            if (sent != message.size())
            {
                throw std::runtime_error(
                    "UDP socket sent a partial datagram");
            }

            std::cout << "Message sent.\n";

            uint8_t buffer[2048]{};

            UdpEndpoint sender;

            const std::size_t received =
                socket.receiveFrom(buffer,
                                   sizeof(buffer),
                                   sender);

            if (received > 0)
            {
                std::cout
                    << "Server replied: "
                    << std::string(
                           reinterpret_cast<char *>(buffer),
                           static_cast<std::size_t>(received))
                    << '\n';
            }

            return EXIT_SUCCESS;
        }

        std::cerr << "Unknown mode.\n";
        return EXIT_FAILURE;
    }
    catch (const std::exception &e)
    {
        std::cerr
            << "Fatal error: "
            << e.what()
            << '\n';

        return EXIT_FAILURE;
    }
}
