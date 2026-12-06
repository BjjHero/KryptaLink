string(REPEAT "a" 64 peer_pin)
set(valid "# Secure tunnel configuration
role = initiator
tun_name = krypta0
local_ip = 192.0.2.1
peer_ip = 192.0.2.2
control_port = 51821
data_port = 51820
session_id = 6
ca = certs/ca.pem
certificate = certs/a.pem
private_key = certs/a.key
peer_pin = ${peer_pin}
")
set(config "${CMAKE_CURRENT_BINARY_DIR}/secure-config-test.conf")

function(check_config contents expected)
    file(WRITE "${config}" "${contents}")
    execute_process(COMMAND "${KRYPTALINK}" check-config "${config}"
        RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE error)
    file(REMOVE "${config}")
    if(NOT "${result}" STREQUAL "${expected}")
        message(FATAL_ERROR "Expected ${expected}, got ${result}\n${output}${error}")
    endif()
endfunction()

string(REPLACE "\n" "\r\n" crlf "${valid}")
check_config("${crlf}" 0)
check_config("${valid}max_session_age_seconds=6\n" 0)
check_config("${valid}max_session_age_seconds=1\n" 1)
check_config("${valid}max_session_age_seconds=86401\n" 1)
check_config("${valid}max_session_age_seconds=6\nmax_session_age_seconds=7\n" 1)
check_config("${valid}crl=revocation/ca.crl\n" 0)
check_config("${valid}crl=one.crl\ncrl=two.crl\n" 1)
check_config("${valid}crl=\n" 1)
check_config("${valid}role = responder\n" 1)
check_config("${valid}unknown = value\n" 1)
string(REPLACE "session_id = 6" "# no session ID" missing "${valid}")
check_config("${missing}" 1)
string(REPLACE "data_port = 51820" "data_port = 51821" same_port "${valid}")
check_config("${same_port}" 1)
string(REPLACE "192.0.2.2" "example.test" invalid_ip "${valid}")
check_config("${invalid_ip}" 1)
string(REPLACE "${peer_pin}" "bad" invalid_pin "${valid}")
check_config("${invalid_pin}" 1)
string(REPEAT "x" 16385 oversized)
check_config("${oversized}" 1)

file(WRITE "${config}" "${missing}")
execute_process(COMMAND "${KRYPTALINK}" secure-tunnel --config "${config}" --json
    RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE error)
file(REMOVE "${config}")
if(NOT "${result}" STREQUAL "1" OR NOT "${output}" STREQUAL "" OR
   NOT error MATCHES "^\\{\"event\":\"tunnel_failed\",\"detail\":\"missing config field: session_id\"\\}")
    message(FATAL_ERROR "Invalid config did not produce the expected JSON diagnostic\n${output}${error}")
endif()
