#-------------------------------------------------------------------------------
# TrustECU non-secure integration driver build (B02).
#
# SPDX-License-Identifier: Apache-2.0
#
# Based on tf-m-extras/examples/tf-m-example-ns-app. The TF-M api_ns export
# signs the NS image and assembles tfm_s_ns_signed.bin automatically once the
# `tfm_ns` target exists.
#-------------------------------------------------------------------------------

cmake_minimum_required(VERSION 3.21)

if (NOT DEFINED CONFIG_SPE_PATH OR NOT EXISTS ${CONFIG_SPE_PATH})
    message(FATAL_ERROR "CONFIG_SPE_PATH must point at the secure build api_ns")
endif()

list(APPEND CMAKE_MODULE_PATH ${CONFIG_SPE_PATH}/cmake)
include(${CONFIG_SPE_PATH}/platform/cpuarch.cmake)
include(${CONFIG_SPE_PATH}/cmake/spe_config.cmake)

if (NOT DEFINED TFM_TOOLCHAIN_FILE)
    set(TFM_TOOLCHAIN_FILE ${CONFIG_SPE_PATH}/cmake/toolchain_ns_GNUARM.cmake)
endif()
include(${TFM_TOOLCHAIN_FILE})

project("TrustECU NS" LANGUAGES C ASM)

add_executable(tfm_ns)

# Exported TF-M interfaces (includes the NS image signing/assemble targets).
add_subdirectory(${CONFIG_SPE_PATH} ${CMAKE_BINARY_DIR}/spe)

if (NOT DEFINED VEHICLE_TEST_VECTORS_DIR)
    set(VEHICLE_TEST_VECTORS_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../build/generated)
endif()

target_sources(tfm_ns
    PRIVATE
        main.c
        gateway.c
        json.c
        ota.c
        session.c
        vehicle_policy_client.c
        ${CONFIG_SPE_PATH}/interface/src/os_wrapper/tfm_ns_interface_bare_metal.c
        $<$<C_COMPILER_ID:GNU>:syscalls_stub.c>
)

target_include_directories(tfm_ns
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_CURRENT_SOURCE_DIR}/../secure/vehicle_policy/include
        ${VEHICLE_TEST_VECTORS_DIR}
)

if (VEHICLE_TEST_ISOLATION)
    target_compile_definitions(tfm_ns PRIVATE VEHICLE_TEST_ISOLATION)
endif()

if (VEHICLE_TEST_SECURE_READ)
    target_compile_definitions(tfm_ns PRIVATE VEHICLE_TEST_SECURE_READ)
endif()

target_link_libraries(tfm_ns
    PRIVATE
        tfm_api_ns
)

if (CONFIG_TFM_USE_TRUSTZONE)
    target_link_libraries(tfm_ns
        PRIVATE
            tfm_api_ns_tz
    )
endif()

set_target_properties(tfm_ns PROPERTIES
    SUFFIX ".axf"
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
)

# Use the in-repo NS linker script so the integration driver gets a larger
# stack than the AN521 platform default (0x1E0).
target_add_scatter_file(tfm_ns ${CMAKE_CURRENT_SOURCE_DIR}/linker)

target_link_options(tfm_ns
    PRIVATE
        $<$<C_COMPILER_ID:GNU>:-Wl,-Map=${CMAKE_BINARY_DIR}/bin/tfm_ns.map>
        $<$<C_COMPILER_ID:ARMClang>:--map>
        $<$<C_COMPILER_ID:IAR>:--map\;${CMAKE_BINARY_DIR}/bin/tfm_ns.map>
)

add_convert_to_bin_target(tfm_ns)
