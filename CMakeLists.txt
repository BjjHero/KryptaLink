cmake_minimum_required(VERSION 3.16)

project(
    KryptaLink
    VERSION 0.1.0
    DESCRIPTION "A secure point-to-point VPN for Linux"
    LANGUAGES CXX
)

set(CMAKE_CXX_EXTENSIONS OFF)

option(KRYPTALINK_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" OFF)
option(KRYPTALINK_BUILD_SESSION_PROBE "Build the M5 DTLS loopback probe" OFF)
option(KRYPTALINK_BUILD_SESSIONS "Build the authenticated DTLS session library" OFF)
option(KRYPTALINK_BUILD_DATA_PLANE "Build encrypted packet protection" OFF)
option(KRYPTALINK_SANITIZERS "Enable address and undefined-behavior sanitizers" OFF)
option(KRYPTALINK_BUILD_FUZZERS "Build Clang/libFuzzer targets (secure build required)" OFF)
option(KRYPTALINK_BUILD_BENCHMARK "Build the encrypted record microbenchmark" OFF)

if(KRYPTALINK_SANITIZERS OR KRYPTALINK_BUILD_FUZZERS)
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        message(FATAL_ERROR "Sanitizers require GCC or Clang")
    endif()
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
endif()
if(KRYPTALINK_BUILD_FUZZERS)
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang" OR NOT KRYPTALINK_BUILD_DATA_PLANE)
        message(FATAL_ERROR "Fuzzers require Clang and KRYPTALINK_BUILD_DATA_PLANE=ON")
    endif()
    add_compile_options(-fsanitize=fuzzer-no-link)
endif()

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

add_library(kryptalink_clock src/session_clock.cpp)
target_include_directories(kryptalink_clock PUBLIC include)
target_compile_features(kryptalink_clock PUBLIC cxx_std_20)
kryptalink_enable_warnings(kryptalink_clock)

add_library(
    kryptalink_core
    src/ipv4_packet.cpp
    src/tun.cpp
    src/tunnel_runtime.cpp
    src/udp_socket.cpp
    src/udp_transport.cpp
    src/vpn_frame.cpp
)

target_include_directories(
    kryptalink_core
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_compile_features(kryptalink_core PUBLIC cxx_std_20)
target_link_libraries(kryptalink_core PUBLIC kryptalink_clock)
kryptalink_enable_warnings(kryptalink_core)

add_executable(kryptalink src/main.cpp)
target_link_libraries(kryptalink PRIVATE kryptalink_core)
kryptalink_enable_warnings(kryptalink)

if(KRYPTALINK_BUILD_SESSIONS OR KRYPTALINK_BUILD_SESSION_PROBE OR KRYPTALINK_BUILD_DATA_PLANE)
    if(CMAKE_VERSION VERSION_LESS 3.18)
        message(FATAL_ERROR "Secure session targets require CMake 3.18 for OpenSSL 3 support")
    endif()
    find_package(OpenSSL 3.0 REQUIRED COMPONENTS SSL Crypto)
    add_library(kryptalink_sessions src/secure_session.cpp)
    target_include_directories(kryptalink_sessions PUBLIC include)
    target_compile_features(kryptalink_sessions PUBLIC cxx_std_20)
    target_link_libraries(kryptalink_sessions PUBLIC kryptalink_clock PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    kryptalink_enable_warnings(kryptalink_sessions)
endif()

if(KRYPTALINK_BUILD_DATA_PLANE)
    add_library(kryptalink_data_plane src/encrypted_data.cpp src/peer_router.cpp)
    target_link_libraries(kryptalink_data_plane
        PUBLIC kryptalink_core kryptalink_sessions
        PRIVATE OpenSSL::Crypto)
    kryptalink_enable_warnings(kryptalink_data_plane)
    target_link_libraries(kryptalink PRIVATE kryptalink_data_plane)
    find_package(Threads REQUIRED)
    target_sources(kryptalink PRIVATE src/secure_hub.cpp)
    target_link_libraries(kryptalink PRIVATE Threads::Threads)
    target_compile_definitions(kryptalink PRIVATE KRYPTALINK_ENABLE_DATA_PLANE)
endif()

if(KRYPTALINK_BUILD_SESSION_PROBE)
    find_package(Threads REQUIRED)
    add_executable(kryptalink_session_probe src/session_probe.cpp)
    target_link_libraries(kryptalink_session_probe PRIVATE kryptalink_sessions OpenSSL::Crypto Threads::Threads)
    kryptalink_enable_warnings(kryptalink_session_probe)
endif()

include(CTest)

if(KRYPTALINK_BUILD_DATA_PLANE)
    install(TARGETS kryptalink RUNTIME DESTINATION bin)
    install(PROGRAMS scripts/kryptalink-tun DESTINATION libexec)
    install(FILES packaging/kryptalink@.service packaging/kryptalink-hub@.service
        DESTINATION lib/systemd/system)
    install(FILES packaging/network.env.example packaging/peer.conf.example
        packaging/hub.conf.example packaging/hub-client.conf.example
        DESTINATION share/kryptalink/examples)
    install(FILES README.md ROADMAP.md LICENSE DESTINATION share/doc/kryptalink)
    install(DIRECTORY docs DESTINATION share/doc/kryptalink)
endif()

if(KRYPTALINK_BUILD_BENCHMARK)
    if(NOT KRYPTALINK_BUILD_DATA_PLANE)
        message(FATAL_ERROR "The record benchmark requires the secure build")
    endif()
    add_executable(kryptalink_record_benchmark tests/record_benchmark.cpp)
    target_link_libraries(kryptalink_record_benchmark PRIVATE kryptalink_data_plane)
    kryptalink_enable_warnings(kryptalink_record_benchmark)
endif()

if(KRYPTALINK_BUILD_FUZZERS)
    foreach(kind frames records handshake)
        add_executable(kryptalink_fuzz_${kind} tests/fuzz_${kind}.cpp)
        target_link_libraries(kryptalink_fuzz_${kind} PRIVATE kryptalink_data_plane OpenSSL::SSL)
        target_link_options(kryptalink_fuzz_${kind} PRIVATE -fsanitize=fuzzer)
        kryptalink_enable_warnings(kryptalink_fuzz_${kind})
    endforeach()
endif()

if(BUILD_TESTING)
    add_executable(kryptalink_session_clock_tests tests/session_clock_tests.cpp)
    target_link_libraries(kryptalink_session_clock_tests PRIVATE kryptalink_clock)
    target_link_options(kryptalink_session_clock_tests PRIVATE -Wl,--wrap=clock_gettime)
    kryptalink_enable_warnings(kryptalink_session_clock_tests)
    add_test(NAME session_clock COMMAND kryptalink_session_clock_tests)
    if(KRYPTALINK_BUILD_SESSION_PROBE)
        find_package(Python3 REQUIRED COMPONENTS Interpreter)
        add_test(NAME certificate_revocation COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/crl_tests.py" "$<TARGET_FILE:kryptalink_session_probe>")
        set_tests_properties(certificate_revocation PROPERTIES TIMEOUT 180)
        add_test(NAME session_io COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/session_io_tests.py" "$<TARGET_FILE:kryptalink_session_probe>")
        set_tests_properties(session_io PROPERTIES TIMEOUT 30)
    endif()
    if(KRYPTALINK_BUILD_DATA_PLANE)
        add_library(kryptalink_test_suspend_clock SHARED tests/suspend_clock_shim.cpp)
        target_compile_features(kryptalink_test_suspend_clock PRIVATE cxx_std_20)
        target_link_libraries(kryptalink_test_suspend_clock PRIVATE ${CMAKE_DL_LIBS})
        # The preload helper must not load a sanitizer runtime before the executable.
        if(KRYPTALINK_SANITIZERS OR KRYPTALINK_BUILD_FUZZERS)
            target_compile_options(kryptalink_test_suspend_clock PRIVATE -fno-sanitize=all)
            target_link_options(kryptalink_test_suspend_clock PRIVATE -fno-sanitize=all)
        endif()
        kryptalink_enable_warnings(kryptalink_test_suspend_clock)
        add_executable(kryptalink_handshake_backoff_tests tests/handshake_backoff_tests.cpp)
        target_include_directories(kryptalink_handshake_backoff_tests PRIVATE include)
        target_compile_features(kryptalink_handshake_backoff_tests PRIVATE cxx_std_20)
        kryptalink_enable_warnings(kryptalink_handshake_backoff_tests)
        add_test(NAME handshake_backoff COMMAND kryptalink_handshake_backoff_tests)
        add_executable(kryptalink_peer_router_tests tests/peer_router_tests.cpp)
        target_link_libraries(kryptalink_peer_router_tests PRIVATE kryptalink_data_plane)
        kryptalink_enable_warnings(kryptalink_peer_router_tests)
        add_test(NAME peer_router COMMAND kryptalink_peer_router_tests)
        add_test(NAME hub_config COMMAND "${CMAKE_COMMAND}"
            "-DKRYPTALINK=$<TARGET_FILE:kryptalink>"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/hub_config_tests.cmake")
        add_executable(kryptalink_encrypted_data_tests tests/encrypted_data_tests.cpp)
        target_link_libraries(kryptalink_encrypted_data_tests PRIVATE kryptalink_data_plane)
        kryptalink_enable_warnings(kryptalink_encrypted_data_tests)
        add_test(NAME encrypted_data COMMAND kryptalink_encrypted_data_tests)
        add_test(NAME secure_config COMMAND "${CMAKE_COMMAND}"
            "-DKRYPTALINK=$<TARGET_FILE:kryptalink>"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/secure_config_tests.cmake")
    endif()

    add_executable(
        kryptalink_system_tests
        tests/system_primitives_tests.cpp
    )
    target_link_libraries(kryptalink_system_tests PRIVATE kryptalink_core)
    kryptalink_enable_warnings(kryptalink_system_tests)

    add_test(NAME system_primitives COMMAND kryptalink_system_tests)

    add_executable(
        kryptalink_frame_tests
        tests/vpn_frame_tests.cpp
    )
    target_link_libraries(kryptalink_frame_tests PRIVATE kryptalink_core)
    kryptalink_enable_warnings(kryptalink_frame_tests)

    add_test(NAME vpn_frames COMMAND kryptalink_frame_tests)

    add_executable(
        kryptalink_transport_tests
        tests/udp_transport_tests.cpp
    )
    target_link_libraries(kryptalink_transport_tests PRIVATE kryptalink_core)
    kryptalink_enable_warnings(kryptalink_transport_tests)

    add_test(NAME udp_transport COMMAND kryptalink_transport_tests)

    add_executable(
        kryptalink_tunnel_tests
        tests/tunnel_runtime_tests.cpp
    )
    target_link_libraries(kryptalink_tunnel_tests PRIVATE kryptalink_core)
    if(KRYPTALINK_BUILD_DATA_PLANE)
        target_link_libraries(kryptalink_tunnel_tests PRIVATE kryptalink_data_plane)
        target_compile_definitions(kryptalink_tunnel_tests PRIVATE KRYPTALINK_ENABLE_DATA_PLANE)
    endif()
    kryptalink_enable_warnings(kryptalink_tunnel_tests)

    add_test(NAME tunnel_runtime COMMAND kryptalink_tunnel_tests)
    set_tests_properties(tunnel_runtime PROPERTIES TIMEOUT 10)
endif()
