cmake_minimum_required(VERSION 3.16)

project(
    KryptaLink
    VERSION 0.1.0
    DESCRIPTION "A secure point-to-point VPN for Linux"
    LANGUAGES CXX
)

option(KRYPTALINK_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" OFF)

function(kryptalink_enable_warnings target)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4)
        if(KRYPTALINK_WARNINGS_AS_ERRORS)
            target_compile_options(${target} PRIVATE /WX)
        endif()
    else()
        target_compile_options(
            ${target}
            PRIVATE
                -Wall
                -Wextra
                -Wpedantic
                -Wconversion
                -Wsign-conversion
                -Wshadow
        )
        if(KRYPTALINK_WARNINGS_AS_ERRORS)
            target_compile_options(${target} PRIVATE -Werror)
        endif()
    endif()
endfunction()

add_library(
    kryptalink_core
    src/tun.cpp
    src/udp_socket.cpp
)

target_include_directories(
    kryptalink_core
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_compile_features(kryptalink_core PUBLIC cxx_std_20)
set_target_properties(kryptalink_core PROPERTIES CXX_EXTENSIONS OFF)
kryptalink_enable_warnings(kryptalink_core)

add_executable(kryptalink src/main.cpp)
target_link_libraries(kryptalink PRIVATE kryptalink_core)
kryptalink_enable_warnings(kryptalink)

include(CTest)

if(BUILD_TESTING)
    add_executable(
        kryptalink_tests
        tests/system_primitives_tests.cpp
    )
    target_link_libraries(kryptalink_tests PRIVATE kryptalink_core)
    kryptalink_enable_warnings(kryptalink_tests)

    add_test(NAME kryptalink_tests COMMAND kryptalink_tests)
endif()
