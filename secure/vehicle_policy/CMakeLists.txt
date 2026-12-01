#-------------------------------------------------------------------------------
# TrustECU vehicle_policy secure partition build.
#
# SPDX-License-Identifier: Apache-2.0
#
# Mirrors tf-m-extras/examples/example_partition, but as an IPC-model
# Application RoT partition with a build-time command public key.
#-------------------------------------------------------------------------------

if (NOT TFM_PARTITION_VEHICLE_POLICY)
    return()
endif()

cmake_minimum_required(VERSION 3.15)
cmake_policy(SET CMP0079 NEW)

# The target name must match tfm_app_rot_partition_x so the linker places the
# partition in the Application RoT domain.
add_library(tfm_app_rot_partition_vehicle_policy STATIC)

target_sources(tfm_app_rot_partition_vehicle_policy
    PRIVATE
        tfm_vehicle_policy.c
        ${CMAKE_BINARY_DIR}/generated/vehicle_policy/auto_generated/intermedia_tfm_vehicle_policy.c
)

# The load info file includes the static data of the partition.
target_sources(tfm_partitions
    INTERFACE
        ${CMAKE_BINARY_DIR}/generated/vehicle_policy/auto_generated/load_info_tfm_vehicle_policy.c
)

add_dependencies(tfm_app_rot_partition_vehicle_policy manifest_tool)

# A generated command public key may be injected at build time (make test).
# It takes precedence over the committed default in include/.
set(VEHICLE_CMD_PUBKEY_DIR "" CACHE PATH
    "Directory containing a build-time vehicle_command_pubkey.h")
if (VEHICLE_CMD_PUBKEY_DIR AND EXISTS "${VEHICLE_CMD_PUBKEY_DIR}/vehicle_command_pubkey.h")
    target_include_directories(tfm_app_rot_partition_vehicle_policy
        PRIVATE
            ${VEHICLE_CMD_PUBKEY_DIR}
    )
endif()

target_include_directories(tfm_app_rot_partition_vehicle_policy
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_CURRENT_SOURCE_DIR}/include
    PUBLIC
        ${CMAKE_BINARY_DIR}/generated/vehicle_policy
)

# The ARoT -> PRoT negative read is only meaningful at isolation level 2.
if (TFM_ISOLATION_LEVEL EQUAL 2)
    target_compile_definitions(tfm_app_rot_partition_vehicle_policy
        PRIVATE
            VEHICLE_POLICY_TEST_ISOLATION
    )
endif()

target_link_libraries(tfm_app_rot_partition_vehicle_policy
    PRIVATE
        tfm_sprt
        psa_crypto_config
)

############################ Partition Defs ####################################

target_link_libraries(tfm_partitions
    INTERFACE
        tfm_app_rot_partition_vehicle_policy
)

target_compile_definitions(tfm_config
    INTERFACE
        TFM_PARTITION_VEHICLE_POLICY
)
