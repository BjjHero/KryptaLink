string(REPEAT "a" 64 first_pin)
string(REPEAT "b" 64 second_pin)
set(valid "tun_name=hub0
local_ip=127.0.0.1
tunnel_ip=10.77.0.1
ca=ca.pem
certificate=hub.pem
private_key=hub.key
idle_timeout_seconds=300
peer=responder,127.0.0.2,51821,51820,11,10.77.0.2,${first_pin}
peer=responder,127.0.0.3,51823,51822,12,10.77.0.3,${second_pin}
")
set(config "${CMAKE_CURRENT_BINARY_DIR}/hub-test.conf")
function(check contents expected)
    file(WRITE "${config}" "${contents}")
    execute_process(COMMAND "${KRYPTALINK}" check-hub-config "${config}"
        RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE error)
    file(REMOVE "${config}")
    if(NOT "${result}" STREQUAL "${expected}")
        message(FATAL_ERROR "Expected ${expected}, got ${result}\n${output}${error}")
    endif()
endfunction()
check("${valid}" 0)
check("${valid}max_session_age_seconds=6\n" 0)
check("${valid}max_session_age_seconds=1\n" 1)
check("${valid}max_session_age_seconds=86401\n" 1)
check("${valid}max_session_age_seconds=6\nmax_session_age_seconds=7\n" 1)
check("${valid}crl=revocation/ca.crl\n" 0)
check("${valid}crl=one.crl\ncrl=two.crl\n" 1)
check("${valid}crl=\n" 1)
check("${valid}crl=ca.crl\nrekey_interval_seconds=2\n" 0)
check("${valid}rekey_interval_seconds=2\n" 0)
check("${valid}rekey_interval_seconds=0\n" 1)
check("${valid}rekey_interval_seconds=86401\n" 1)
check("${valid}rekey_interval_seconds=2\nrekey_interval_seconds=3\n" 1)
string(REPLACE "\n" "\r\n" crlf "${valid}")
check("${crlf}" 0)
check("${valid}tun_name=other\n" 1)
check("${valid}unknown=value\n" 1)
foreach(pair "51823|51821" "10.77.0.3|10.77.0.2" "12,10|11,10"
             "${second_pin}|${first_pin}" "=300|=0" "hub0|../bad"
             "=300|=86401" "127.0.0.2|not-an-ip")
    string(REPLACE "|" ";" values "${pair}")
    list(GET values 0 before)
    list(GET values 1 after)
    string(REPLACE "${before}" "${after}" invalid "${valid}")
    check("${invalid}" 1)
endforeach()
string(REPEAT "x" 16385 oversized)
check("${oversized}" 1)
