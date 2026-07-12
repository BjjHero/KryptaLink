cmake_minimum_required(VERSION 3.16)

project(KryptaLink)

set(CMAKE_CXX_STANDARD 20)

include_directories(include)

add_executable(
    kryptalink
    src/main.cpp
    src/tun.cpp
    src/udp_socket.cpp
)