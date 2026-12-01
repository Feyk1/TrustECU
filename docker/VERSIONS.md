# TrustECU — version pins (B01 spike)

Resolved on 2026-11-27. The git refs are immutable; the Docker package versions
are what the pinned base image (`ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b`) resolves today and are recorded
here for traceability. The security-relevant pieces (toolchain, QEMU, CMake,
Ninja) are pinned exactly in `docker/Dockerfile`.

## Firmware stack

| Component | Ref | Pin |
| :--- | :--- | :--- |
| TF-M | git tag `TF-Mv2.3.1` | commit `0b40d7806136baadf489febf8e2f91bf87aca63d` |
| tf-m-tests | git tag `TF-Mv2.3.1` | commit `465acb8405fb35b12a624a27062e361afe0025e4` |
| tf-m-extras | commit `2ac90aff6da35cde4a67f2d34076b1adf6ca9161` | (pinned by TF-M `config_base.cmake`) |
| MCUboot | git tag `v2.4.0` | (fetched by TF-M at configure time) |
| TF-PSA-Crypto | git tag `v1.1.1` | (fetched by TF-M at configure time) |

> The documentation labels the release "v2.3.1-LTS" (ADR-001). The actual git
> tag for that release is `TF-Mv2.3.1`; the two names refer to the same code.

## Local patches over the pinned TF-M

| Patch | Files | Why |
| :--- | :--- | :--- |
| `patches/tf-m/0001-an521-fwu-ns-alias.patch` | `platform/ext/target/arm/mps2/an521/cmsis_drivers/Driver_Flash.c`, `bl2/src/default_flash_map.c` | The AN521 IDAU hardwires `0x10000000+` as Secure and the SRAM MPC marks the NS primary slot and the whole secondary partition Non-Secure, so the secure FWU cannot read/write them through the Secure alias. The patch adds a second flash driver on the Non-Secure alias and routes only the FWU partition's NS areas to it (BL2 keeps the Secure alias). See the B05 blocker notes in the private development repository. Applied by `scripts/fetch-deps.sh`. |
| `patches/tf-m/0002-trustecu-hw-id.patch` | `bl2/ext/mcuboot/scripts/wrapper.py`, `bl2/ext/mcuboot/CMakeLists.txt`, `bl2/ext/mcuboot/include/mcuboot_config/mcuboot_config.h.in`, `bl2/ext/mcuboot/mcuboot_default_config.cmake`, `cmake/spe-CMakeLists.cmake`, `config/spe_config.cmake.in`, and adds `lib/ext/mcuboot/0002-trustecu-hw-id.patch` | Hardware ID TLV (B11, ADR-012): a protected `--custom-tlv` on the wrapper, the `TRUSTECU_HW_ID_*` config plumbed through CMake, and a patch over the fetched MCUboot that enforces the TLV in `bootutil_img_validate` before the swap. See `docs/adr/adr-012-hardware-id-tlv.md`. |
| `patches/tf-m/0003-trustecu-ns-encryption.patch` | `bl2/ext/mcuboot/include/mcuboot_config/mcuboot_config.h.in`, `bl2/ext/mcuboot/scripts/wrapper.py`, `cmake/spe-CMakeLists.cmake`, and adds `lib/ext/mcuboot/0003-trustecu-aeskw.patch` | Non-secure image encryption (B12, ADR-013): `--clear` factory model on the wrapper, `MCUBOOT_USE_PSA_CRYPTO` plumbed into `mcuboot_config.h`, and a patch over the fetched MCUboot that adds an AES-KW (RFC 3394) producer to imgtool and a PSA-based KW shim in `aes_kw.h` plus the `encrypted_psa.c` AES-CTR backend. See `docs/adr/adr-013-ns-image-encryption.md`. |

The `0002` patch also drops `lib/ext/mcuboot/0002-trustecu-hw-id.patch` into the
TF-M tree; TF-M's `fetch_remote_library` applies it to MCUboot (`v2.4.0`) at
configure time with `git am`, the same mechanism already used for
`0001-bootutil-Parse-key-ID-for-built-in-keys.patch`.

## Tooling image (`trustecu/toolchain:1.0`, base `ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b`)

| Tool | Version |
| :--- | :--- |
| Arm GNU Toolchain (`arm-none-eabi-gcc`) | 13.2.rel1 (13.2.1 20231009) |
| QEMU (`qemu-system-arm`) | 8.2.2 |
| CMake | 3.28.3 |
| Ninja | 1.11.1 |
| Python | 3.12.3 |
| imgtool | 2.5.1 |
| `check_iat` (tf-m-tools `iat-verifier`) | `TF-Mv2.3.1` → commit `7e3772b096e00986524101b621d6cb945c95309e` |
| `compile_token` / `decompile_token` (tf-m-tools `iat-verifier`) | Same commit; used by the B14 negative-token test |
| pycose | 1.1.0 |
| fastapi / uvicorn / websockets (B04 dashboard) | 0.115.6 / 0.34.0 / 14.1 |
| httpx (FastAPI TestClient in host tests) | 0.28.1 |

> `check_iat` is installed from the tf-m-tools commit that carries the
> `TF-Mv2.3.1` tag. `pycose 1.1.0` needs `cbor2 < 6.0.0`; the image keeps the
> same `cbor2` pin that the TF-M tooling uses.

## Build configuration

| Flag | Value | Why (ADR) |
| :--- | :--- | :--- |
| `TFM_PLATFORM` | `arm/mps2/an521` | Cortex-M33 + TrustZone (ADR-001) |
| `BL2` | `ON` | MCUboot secure boot (ADR-005) |
| `TFM_ISOLATION_LEVEL` | `2` | PRoT/ARoT isolation (ADR-002) |
| `TFM_PARTITION_FIRMWARE_UPDATE` | `ON` | PSA FWU (ADR-005) |
| `MCUBOOT_IMAGE_NUMBER` | `2` | separate S/NS images (ADR-005) |
| `MCUBOOT_UPGRADE_STRATEGY` | `SWAP_USING_MOVE` | trial + rollback (ADR-005) |
| `MCUBOOT_SIGNATURE_TYPE` | `EC-P256` | ECDSA P-256 (ADR-005) |
| `MCUBOOT_DATA_SHARING` | `ON` | MCUboot↔TF-M boot data (required by FWU) |
| `PLATFORM_HAS_FIRMWARE_UPDATE_SUPPORT` | `ON` | AN521 does not set this by default |
| `TFM_PARTITION_PLATFORM` | `ON` | FWU depends on the Platform partition |
| `TFM_PARTITION_VEHICLE_POLICY` | `ON` | TrustECU Application RoT partition (`vehicle_execute/get_pubkey/get_state`) |
| `TFM_EXTRA_PARTITION_PATHS` | `secure/vehicle_policy` | custom partition source dir |
| `TFM_EXTRA_MANIFEST_LIST_FILES` | `secure/vehicle_policy/tfm_vehicle_policy_manifest_list.yaml` | manifest list entry |
| `VEHICLE_CMD_PUBKEY_DIR` | `artifacts/test-keys` | build-time command public key (generated) |
| `TFM_SPM_LOG_LEVEL` | `LOG_LEVEL_INFO` | boot diagnostics |
| `TFM_PARTITION_LOG_LEVEL` | `LOG_LEVEL_INFO` | `vehicle_policy` init line |

The non-secure image is the TrustECU driver in `ns/` (B02), built with
`-S ns` against `build/spe/api_ns`; `example_partition` is no longer built.
The NS linker script in `ns/linker/` raises the AN521 stack from `0x1E0` to
`0x2000` for the integration driver.

## Feature availability (B01 go/no-go inputs)

| Feature | Flag in v2.3.1 | B01 status |
| :--- | :--- | :--- |
| Firmware Update | `TFM_PARTITION_FIRMWARE_UPDATE` | ON; `FWU_COMPONENT_NUMBER=2` (from `MCUBOOT_IMAGE_NUMBER=2`) + `FWU_SUPPORT_TRIAL_STATE` (from `SWAP_USING_MOVE`). `psa_fwu_*` client API present in the NS image. |
| Isolation level 2 | `TFM_ISOLATION_LEVEL=2` | Builds and boots. L2 stability is confirmed in B02. |
| Measured boot | `MCUBOOT_MEASURED_BOOT` (auto from `CONFIG_TFM_BOOT_STORE_MEASUREMENTS` + `..._ENCODED_MEASUREMENTS`, both default ON) | The flag `TFM_PARTITION_MEASURED_BOOT` does **not** exist in v2.3.1. MCUboot-side measurement is ON by default; the measured-boot *service partition* lives in tf-m-extras (`partitions/measured_boot`) and is B14 work. |
| Image encryption | `MCUBOOT_ENC_IMAGES` + `MCUBOOT_ENCRYPT_KW` (AES-KW) or `MCUBOOT_ENCRYPT_RSA` | All three flags exist (default OFF). Not enabled in B01; encryption is B12. |
