"""Bring the splash screen in front of the launcher's own screen. Runs on the hub.

The launcher creates the browser's WEBAPP view stacked behind its own Qt
screen, so the splash page renders full size and nobody sees it. One command
fixes that - `URI://raise?app=WEBAPP`, which the launcher relays to the browser
- but it only works on a browser that has settled: sent too early it reaches
the instance that is on its way out, and the log says it worked while the
screen does not change.

Nothing on this unit can run a script at boot. The rootfs is a read-only
squashfs, /etc with it, and every writable file the rootfs reads is data rather
than code. The one exception is the file CEF reads its extra switches from,
which is why this is started from there, once per browser start.

So this polls instead of sleeping: `core_services`, which serves the channel
this talks to, comes up long after the browser does - over 300 s on one boot -
and polling is the only honest way to wait for something with no fixed time.

Python 3.5, no third-party modules: that is what the hub has.
"""
import base64
import json
import os
import socket
import struct
import sys
import time

HOST = "127.0.0.1"
PORT = 12347            # the plain WebChannel; 12345 is the same thing in TLS
LOCK = "/tmp/.dvh-splash"

INIT, INVOKE, RESPONSE = 3, 6, 10
TARGET = "appManager"
METHOD = "sendCmd"
ARGS = ["_WALE_", "URI://raise?app=WEBAPP"]

GIVE_UP_AFTER = 900.0
BETWEEN_TRIES = 15.0


class Channel:
    def __init__(self, timeout=10.0):
        self.sock = socket.create_connection((HOST, PORT), timeout)
        self.sock.settimeout(timeout)
        self.buf = b""
        self.id = 0
        self._handshake()

    def _handshake(self):
        key = base64.b64encode(os.urandom(16)).decode()
        self.sock.sendall((
            "GET / HTTP/1.1\r\n"
            "Host: %s:%d\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Key: %s\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n" % (HOST, PORT, key)).encode())
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise IOError("closed during the handshake")
            head += chunk
        head, _, rest = head.partition(b"\r\n\r\n")
        if b"101" not in head.split(b"\r\n", 1)[0]:
            raise IOError("the channel refused the upgrade")
        self.buf = rest

    def _read(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise IOError("the channel closed")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def send(self, obj):
        self.id += 1
        obj = dict(obj, id=self.id)
        data = json.dumps(obj).encode("utf-8")
        mask = os.urandom(4)
        body = bytes(c ^ mask[i % 4] for i, c in enumerate(data))
        n = len(data)
        if n < 126:
            head = struct.pack("!BB", 0x81, 0x80 | n)
        elif n < (1 << 16):
            head = struct.pack("!BBH", 0x81, 0x80 | 126, n)
        else:
            head = struct.pack("!BBQ", 0x81, 0x80 | 127, n)
        self.sock.sendall(head + mask + body)
        return self.id

    def recv(self):
        b0, b1 = struct.unpack("!BB", self._read(2))
        n = b1 & 0x7F
        if n == 126:
            n = struct.unpack("!H", self._read(2))[0]
        elif n == 127:
            n = struct.unpack("!Q", self._read(8))[0]
        if b1 & 0x80:
            self._read(4)
        return self._read(n).decode("utf-8", "replace")

    def answer(self, want):
        for _ in range(200):
            try:
                msg = json.loads(self.recv())
            except ValueError:
                continue
            if msg.get("type") == RESPONSE and msg.get("id") == want:
                return msg
        raise IOError("no answer to message %d" % want)

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def once():
    chan = Channel()
    try:
        objs = chan.answer(chan.send({"type": INIT})).get("data") or {}
        obj = objs.get(TARGET)
        if not obj:
            raise IOError("this firmware has no %s" % TARGET)
        index = None
        for m in obj.get("methods") or []:
            if isinstance(m, list) and len(m) >= 2 and m[0] == METHOD:
                index = m[1]
                break
        if index is None:
            raise IOError("%s has no %s" % (TARGET, METHOD))
        chan.send({"type": INVOKE, "object": TARGET, "method": index,
                   "args": list(ARGS)})
        # The launcher does not answer this one; the log line it writes is
        # `Sending URI://raise?app=WEBAPP command to _WALE_`.
        time.sleep(1.0)
        return True
    finally:
        chan.close()


def main():
    started = time.time()
    try:
        while time.time() - started < GIVE_UP_AFTER:
            try:
                if once():
                    return 0
            except Exception:
                pass
            time.sleep(BETWEEN_TRIES)
        return 1
    finally:
        # so the next browser start can try again; the lock only exists to stop
        # the several subprocesses of one start from each running a copy
        try:
            os.rmdir(LOCK)
        except OSError:
            pass


if __name__ == "__main__":
    sys.exit(main())
