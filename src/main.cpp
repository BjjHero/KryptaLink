#include <cstring>
#include <iostream>
#include <string>

#include "udp_socket.hpp"

constexpr uint16_t VPN_PORT = 51820;

int main(int argc, char *argv[])
{
    if (argc < 2)
    {
        std::cout << "Usage:\n";
        std::cout << "  " << argv[0] << " server\n";
        std::cout << "  " << argv[0] << " client <server-ip>\n";
        return 1;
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

            if (!socket.bind(VPN_PORT))
            {
                std::cerr << "Failed to bind UDP socket.\n";
                return 1;
            }

            std::cout << "Listening on UDP port "
                      << VPN_PORT
                      << "...\n";

            uint8_t buffer[1024]{};

            while (true)
            {
                ssize_t received =
                    socket.receive(buffer, sizeof(buffer));

                if (received > 0)
                {
                    std::cout << "Received: "
                              << std::string(
                                     reinterpret_cast<char *>(buffer),
                                     received)
                              << '\n';
                }
            }
        }

        //------------------------------------------------------------
        // Client
        //------------------------------------------------------------
        if (mode == "client")
        {
            if (argc < 3)
            {
                std::cerr << "Missing server IP address.\n";
                return 1;
            }

            UdpSocket socket;

            if (!socket.connect(argv[2], VPN_PORT))
            {
                std::cerr << "Unable to connect.\n";
                return 1;
            }

            const std::string message = "Hello from KryptaLink!";

            socket.send(
                reinterpret_cast<const uint8_t *>(message.data()),
                message.size());

            std::cout << "Message sent.\n";

            return 0;
        }

        std::cerr << "Unknown mode.\n";
        return 1;
    }
    catch (const std::exception &e)
    {
        std::cerr << e.what() << '\n';
        return 1;
    }
}