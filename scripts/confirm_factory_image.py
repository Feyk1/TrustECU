#!/usr/bin/env python3
"""Mark the factory image as confirmed in its MCUboot trailer.

The build signs the S and NS images in MCUboot's TRIAL state (``image_ok`` and
``copy_done`` erased). On AN521 the factory image boots fine, but
``psa_fwu_accept`` writes ``image_ok`` and MCUboot's ``SWAP_USING_MOVE`` clears it
on the next boot because ``copy_done`` is still erased, so the factory image is
never ``READY`` and ``psa_fwu_start`` returns ``BAD_STATE``.

The factory image is the trusted baseline (signed and flashed by the OEM), so mark
both slots confirmed (``image_ok=SET``, ``copy_done=SET``) at build time. An OTA
candidate is still swapped in as TRIAL and needs its own explicit ``accept``.

Run on the combined ``tfm_s_ns_signed.bin`` (secure slot first, non-secure slot at
``FLASH_S_PARTITION_SIZE``). The trailer is outside the measured header/payload/
TLV area, so this does not change the B14 measurements.
"""
import argparse
import sys

# AN521 multiple-image layout (must match flash_layout.h).
SLOT_SIZE = 0x80000
NUM_SLOTS = 2
BOOT_MAX_ALIGN = 8
BOOT_MAGIC_SZ = 16

MAGIC_OFF_FROM_END = BOOT_MAGIC_SZ
IMAGE_OK_OFF_FROM_END = BOOT_MAGIC_SZ + BOOT_MAX_ALIGN
COPY_DONE_OFF_FROM_END = BOOT_MAGIC_SZ + 2 * BOOT_MAX_ALIGN
BOOT_FLAG_SET = 0x01


def confirm_image(path: str) -> int:
    with open(path, "rb") as fh:
        data = bytearray(fh.read())

    expected = SLOT_SIZE * NUM_SLOTS
    if len(data) != expected:
        raise SystemExit(
            "%s: expected %d bytes (%d slots of 0x%x), got %d"
            % (path, expected, NUM_SLOTS, SLOT_SIZE, len(data))
        )

    changed = 0
    for slot in range(NUM_SLOTS):
        base = slot * SLOT_SIZE
        magic_off = base + SLOT_SIZE - MAGIC_OFF_FROM_END
        image_ok_off = base + SLOT_SIZE - IMAGE_OK_OFF_FROM_END
        copy_done_off = base + SLOT_SIZE - COPY_DONE_OFF_FROM_END

        magic = data[magic_off:magic_off + BOOT_MAGIC_SZ]
        if magic == b"\xff" * BOOT_MAGIC_SZ:
            raise SystemExit(
                "%s: slot %d has no MCUboot trailer magic at 0x%x"
                % (path, slot, magic_off)
            )

        for off, name in ((image_ok_off, "image_ok"), (copy_done_off, "copy_done")):
            if data[off] != BOOT_FLAG_SET:
                data[off] = BOOT_FLAG_SET
                changed += 1
                print("slot %d: %s @0x%x -> SET" % (slot, name, off))

    if changed == 0:
        print("%s: already confirmed" % path)
        return 0

    with open(path, "wb") as fh:
        fh.write(data)
    print("%s: confirmed %d trailer flags" % (path, changed))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("image", help="combined tfm_s_ns_signed.bin")
    args = ap.parse_args()
    return confirm_image(args.image)


if __name__ == "__main__":
    sys.exit(main())