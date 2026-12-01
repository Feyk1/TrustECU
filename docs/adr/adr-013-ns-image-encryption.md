# ADR-013 — Non-secure image encryption (B12)

- **Date:** 2026-11-29
- **Status:** Accepted
- **Decision makers:** Francisco Torres
- **Project context:** B12 encrypts the non-secure image at rest in the staging slot and decrypts it in BL2, reusing the OTA/hardware-ID/measured-boot stack from ADR-005/ADR-012.

## Context

ADR-005 commits to encrypting the non-secure image (`MCUBOOT_ENC_IMAGES=ON`, AES key wrap or RSA-wrapped key, `MCUBOOT_KEY_ENC_NS`) with a test KEK in BL2. B12 fixes the concrete choices that ADR-005 left open: the cipher, the KEK material and its custody, the factory image model, and the BL2 decrypt path. The secure image stays signed but unencrypted (documented option).

## Decision

- **Payload cipher:** AES-256-CTR (`MCUBOOT_ENC_KEY_LEN=256`). The IV/nonce is zero per image; confidentiality relies on a fresh random per-image key, never reused.
- **Key wrapping:** AES-256-KW (RFC 3394, `MCUBOOT_ENCRYPT_KW=ON`), not RSA-OAEP. RSA was discarded: the shipped MCUboot test RSA pair does not match the private key embedded in TF-M's `keys_enc.c`, and TF-M's BL2 only compiles the RSA driver when signatures are RSA (we sign EC-P256). AES-KW reuses the AES backend already required for CTR.
- **KEK:** the upstream TF-M test constant `enc_key_ns[32]` from `bl2/ext/mcuboot/keys_enc.c` (public test material). It is materialised to `artifacts/test-keys/kek_ns.b64` by `scripts/gen_kek.py` so BL2 and the signing side use byte-identical key material. Custody per ADR-008: test key in BL2, production path is OTP/HSM.
- **Factory model:** the factory NS image is signed with `-E <KEK> --clear` (MCUboot's documented factory programming model: `ENCRYPTED` flag + `ENCKW` TLV + plaintext payload). It boots as a plaintext primary and is re-encrypted by MCUboot whenever it is moved to the staging slot. The secure image is never encrypted.
- **Decrypt point:** pre-swap validation decrypts the candidate on the fly (`bootutil_img_hash`, `MUST_DECRYPT`) and verifies signature/hash over plaintext before any swap; the swap copies decrypt block by block (`boot_copy_region`). Revert re-encrypts the previous image into staging.
- **Fail-closed:** a missing/malformed `ENCKW` TLV, a wrong KEK (RFC 3394 unwrap integrity failure) or corrupt ciphertext (signed-hash mismatch) rejects the candidate before the swap; the previous image stays intact. BL2 logs the reason.
- **BL2 backend:** TF-M builds against TF-PSA-Crypto, so `aes_kw.h` is reimplemented on top of `mbedtls_nist_kw_unwrap` (PSA key ID), and `encrypted_psa.c` provides the AES-CTR backend. `common.h`/`oid.h`/`asn1.h` are guarded so KW-only builds do not pull in the unavailable mbedtls headers.

## Alternatives considered

- **RSA-OAEP.** Discarded: no matching test key pair and no RSA driver in BL2 with EC-P256 signatures; larger crypto surface in BL2.
- **A project-generated KEK patched into `keys_enc.c`.** Discarded: same publicity as the upstream constant (repo and binary are public) with a larger reviewable delta.
- **Factory image without the `ENCRYPTED` flag.** Discarded: the first swap would leave the previous (plaintext) image in staging, weakening the "staging holds no plaintext" criterion.
- **Encrypting the secure image too.** Documented option, out of scope for v1 (ADR-005, Alternative G).

## Consequences

### Positive

- The staging slot holds ciphertext for every OTA candidate and after every revert (from the second update onward; the QEMU combined factory image is plaintext for both slots and is documented as such).
- BL2 decrypts before swap, so a bad candidate never reaches the primary slot.
- No new BL2 C crypto code beyond a PSA-based KW shim; the KEK stays a test constant.

### Negative

- TF-M v2.3.1 does not ship a working KW backend for AN521; B12 adds a PSA-based shim in `patches/tf-m/.../0003-trustecu-aeskw.patch`. Any change to it requires human review.
- The QEMU combined factory image (`tfm_s_ns_signed.bin`) is plaintext in both slots; the staging-no-plaintext invariant is verified on OTA candidates.
- The KEK is a public test constant; confidentiality is only as strong as its documented custody limitation.

## Complexity and review

| Change | Complexity | Review |
| :--- | :--- | :--- |
| AES-KW producer in imgtool | Medium | Human (RFC 3394 wrap, key length, TLV tag) |
| PSA-based KW shim in `aes_kw.h` | Medium | Human (PSA import, unwrap, error handling) |
| Factory `--clear` model in CMake/wrapper | Low | Human (flag + TLV + payload) |
| `run_b12.py` test matrix | Medium | Human (negative fabrication, flash scan) |

**Handoff rule:** the BL2/KEK/cipher delta is reviewed line by line before merge, following the project's review rules.

## References

- ADR-005, ADR-008, ADR-012.
- MCUboot encrypted images documentation (`docs/encrypted_images.md`).
- RFC 3394 (AES Key Wrap).
