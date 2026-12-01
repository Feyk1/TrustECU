"""Contract tests for the UDS builders and decoders (B03, host only)."""

import unittest

from host.common import models, uds


class UdsTest(unittest.TestCase):
    def test_build_read(self):
        request = uds.build_read("c-1", models.DID_VIN)
        self.assertEqual(request["v"], 1)
        self.assertEqual(request["type"], "uds")
        self.assertEqual(request["sid"], "0x22")
        self.assertEqual(request["payload"], "f190")

    def test_build_signed(self):
        signature = bytes(range(64))
        request = uds.build_signed("c-2", models.SID_ROUTINE, 0x01, 7,
                                   signature, b"payload")
        self.assertEqual(request["sid"], "0x31")
        self.assertEqual(request["sub"], "0x01")
        self.assertEqual(request["ctr"], 7)
        self.assertEqual(request["payload"], b"payload".hex())
        self.assertEqual(len(request["sig"]), 128)

    def test_parse_counters(self):
        raw = ((1).to_bytes(4, "little") + (2).to_bytes(4, "little")
               + (3).to_bytes(4, "little"))
        self.assertEqual(uds.parse_counters(raw.hex()),
                         {"allowed": 1, "denied": 2, "last_counter": 3})

    def test_parse_counters_rejects_short_payload(self):
        self.assertIsNone(uds.parse_counters("00"))
        self.assertIsNone(uds.parse_counters(""))

    def test_nrc_mapping(self):
        self.assertEqual(uds.nrc_for(models.REASON_REPLAY), 0x24)
        self.assertEqual(uds.nrc_for(models.REASON_BAD_SIGNATURE), 0x35)
        self.assertEqual(uds.nrc_for(models.REASON_NOT_PERMITTED), 0x22)
        self.assertEqual(uds.nrc_for(models.REASON_RANGE), 0x31)
        self.assertIsNone(uds.nrc_for(models.REASON_OK))


if __name__ == "__main__":
    unittest.main()
