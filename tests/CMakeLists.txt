find_package(Python3 3.12 REQUIRED COMPONENTS Interpreter)

option(EXECUTE_SUDO_TESTS "Execute the tests which require the root privileges" OFF)

set(BASE_TEST_NAME base_test)

add_test(
    NAME ${BASE_TEST_NAME}
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/${BASE_TEST_NAME}.py
        --binary-path $<TARGET_FILE:${PROJECT_NAME}>
        --work-path ${CMAKE_CURRENT_BINARY_DIR}/${BASE_TEST_NAME})

set_tests_properties(${BASE_TEST_NAME} PROPERTIES TIMEOUT 120 RUN_SERIAL TRUE)

if (EXECUTE_SUDO_TESTS)
    set(AF_PACKET_TEST_NAME af_packet_test)

    add_test(
        NAME ${AF_PACKET_TEST_NAME}
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/${AF_PACKET_TEST_NAME}.py
            --binary-path $<TARGET_FILE:${PROJECT_NAME}>
            --work-path ${CMAKE_CURRENT_BINARY_DIR}/${AF_PACKET_TEST_NAME})

    set_tests_properties(${AF_PACKET_TEST_NAME} PROPERTIES LABELS sudo TIMEOUT 120 RUN_SERIAL TRUE)
endif()