"""Contract tests for the host serial transport (B03, host only)."""

import json
import socket
import threading
import unittest

from host.common import transport


class TransportTest(unittest.TestCase):
    def setUp(self):
        self.left, self.right = socket.socketpair()
        self.wire = transport.SerialTransport.from_socket(self.left, timeout=2.0)

    def tearDown(self):
        self.wire.close()
        self.right.close()

    def test_send_line_is_json_with_newline(self):
        self.wire.send_line({"v": 1, "id": "c-1"})
        data = self.right.recv(4096)
        self.assertTrue(data.endswith(b"\n"))
        self.assertEqual(json.loads(data.decode()), {"v": 1, "id": "c-1"})

    def test_request_skips_non_json_lines(self):
        def server():
            self.right.sendall(b"BL2 booting\r\n")
            self.right.sendall(b'{"type":"result","id":"c-1","status":"OK",'
                               b'"reason":"VEHICLE_OK"}\n')

        thread = threading.Thread(target=server)
        thread.start()
        response = self.wire.request({"v": 1, "id": "c-1"})
        thread.join()
        self.assertEqual(response["reason"], "VEHICLE_OK")

    def test_request_ignores_other_ids(self):
        def server():
            self.right.sendall(b'{"type":"result","id":"other","status":"OK"}\n')
            self.right.sendall(b'{"type":"result","id":"c-2","status":"DENY",'
                               b'"reason":"REPLAY"}\n')

        thread = threading.Thread(target=server)
        thread.start()
        response = self.wire.request({"v": 1, "id": "c-2"})
        thread.join()
        self.assertEqual(response["id"], "c-2")
        self.assertEqual(response["reason"], "REPLAY")

    def test_read_line_timeout(self):
        self.assertIsNone(self.wire.read_line(0.1))


if __name__ == "__main__":
    unittest.main()
