#include <iostream>

#include "tun.hpp"

int main()
{
    // Create a virtual Layer-3 interface named "krypta0".
    TunDevice tun("krypta0");

    if (!tun.create())
    {
        std::cerr << "Failed to create TUN interface.\n";
        return 1;
    }

    std::cout << "TUN interface created successfully.\n";

    // Keep the application running.
    // Future versions will replace this loop with:
    //  - Packet capture
    //  - Encryption
    //  - UDP transport
    while (true)
    {
    }
}