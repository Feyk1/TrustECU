"""Host-side transport for the QEMU UART unix socket (B03)."""

import json
import socket
import time

from . import envelope, models, uds


class SerialTransport:
    """Line-based JSON transport over a unix socket exposed by QEMU."""

    def __init__(self, path, timeout=5.0):
        self.path = path
        self.timeout = timeout
        self._socket = None
        self._buffer = b""

    @classmethod
    def from_socket(cls, sock, timeout=5.0):
        """Wrap an existing connected socket (used by the host tests)."""
        instance = cls("<socket>", timeout)
        instance._socket = sock
        return instance

    def connect(self, retries=100, delay=0.1):
        last_error = None
        for _ in range(retries):
            try:
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sock.settimeout(self.timeout)
                sock.connect(self.path)
                self._socket = sock
                return
            except OSError as error:  # socket not ready yet
                last_error = error
                time.sleep(delay)
        raise RuntimeError("could not connect to %s: %s" % (self.path, last_error))

    def close(self):
        if self._socket is not None:
            try:
                self._socket.close()
            finally:
                self._socket = None

    def send_line(self, payload):
        if self._socket is None:
            raise RuntimeError("transport is not connected")
        data = json.dumps(payload, separators=(",", ":")).encode("utf-8") + b"\n"
        self._socket.sendall(data)

    def send_raw(self, text):
        """Send raw bytes (used to test malformed input)."""
        if self._socket is None:
            raise RuntimeError("transport is not connected")
        self._socket.sendall(text.encode("utf-8") + b"\n")

    def read_line(self, timeout=None):
        if self._socket is None:
            raise RuntimeError("transport is not connected")
        deadline = time.monotonic() + (self.timeout if timeout is None else timeout)
        while b"\n" not in self._buffer:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            self._socket.settimeout(remaining)
            try:
                chunk = self._socket.recv(4096)
            except socket.timeout:
                return None
            if not chunk:
                return None
            self._buffer += chunk
        line, self._buffer = self._buffer.split(b"\n", 1)
        return line.decode("utf-8", "replace").rstrip("\r")

    def wait_for(self, needle, timeout):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            line = self.read_line(deadline - time.monotonic())
            if line is None:
                continue
            if needle in line:
                return line
        return None

    def request(self, payload, timeout=None):
        self.send_line(payload)
        deadline = time.monotonic() + (self.timeout if timeout is None else timeout)
        while time.monotonic() < deadline:
            line = self.read_line(deadline - time.monotonic())
            if line is None:
                return None
            try:
                response = json.loads(line)
            except json.JSONDecodeError:
                continue
            if response.get("type") == "result" and response.get("id") == payload.get("id"):
                return response
        return None


def parse_reason(response):
    if response is None:
        return models.REASON_INTERNAL
    return response.get("reason", models.REASON_INTERNAL)


def parse_data(response):
    if response is None:
        return b""
    value = response.get("data", "")
    try:
        return bytes.fromhex(value)
    except ValueError:
        return b""
