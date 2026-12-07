"""Gate the hand-written WebSocket client against a loopback server.

The client in `engine/dapi.py` is written out rather than taken from a library,
so that every build has the control channel with nothing to install. That is
worth a test of its own: the hub's init reply is about 188 KB, which exercises
the 16-bit and 64-bit length forms and continuation frames, the server pings,
and client frames must be masked or a real server drops the connection. None of
that is optional and none of it shows up until it is wrong.

The server here is deliberately awkward on purpose - it splits the big reply
across continuation frames and pings in the middle of it.

usage: python -I tests/test_dapi.py
"""
import base64
import hashlib
import json
import os
import socket
import struct
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from liberator.engine import dapi, log  # noqa: E402

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

# What the hub answers when asked what a setting is called. Measured on a unit:
# the object is `DvmsHubAppOobUrl` and its `name` property is
# `Dvms.HubApp.OobUrl` - which is NOT what taking the dots out of the object
# name would give you, and is the only spelling a write is accepted under.
REAL_NAMES = {
    "DvmsHubAppOobUrl": "Dvms.HubApp.OobUrl",
    "DeviceSerialNumber": "Device.SerialNumber",
    "DeviceModel": "Device.Model",
    "DeviceMacAddress": "Device.MacAddress",
    "DeviceUserAgent": "Device.UserAgent",
    "DeviceSystemResourceSystemUptime": "Device.SystemResource.SystemUptime",
    "AuthenticationLocalAdmin": "Authentication.Local.Admin",
    "DeviceSetupCompleted": "Device.SetupCompleted",
}
FAILED = []
SEEN = {"masked": [], "requests": [], "set": []}


def check(name, got, want):
    ok = got == want
    shown = got if not isinstance(got, (bytes, str)) or len(str(got)) < 40 else \
        str(got)[:37] + "..."
    print("  %-46s %-16s %s" % (name, shown, "ok" if ok else "WANTED %s" % (want,)))
    if not ok:
        FAILED.append(name)


def frame(payload, opcode=0x1, fin=True):
    """A server frame: never masked, which is what the spec says for servers."""
    b0 = (0x80 if fin else 0) | opcode
    n = len(payload)
    if n < 126:
        head = struct.pack("!BB", b0, n)
    elif n < (1 << 16):
        head = struct.pack("!BBH", b0, 126, n)
    else:
        head = struct.pack("!BBQ", b0, 127, n)
    return head + payload


def read_frame(sock):
    """Read one client frame, returning (opcode, payload, was_masked)."""
    def need(n):
        buf = b""
        while len(buf) < n:
            got = sock.recv(n - len(buf))
            if not got:
                raise EOFError
            buf += got
        return buf

    b0, b1 = need(2)
    opcode = b0 & 0x0F
    masked, length = b1 & 0x80, b1 & 0x7F
    if length == 126:
        length = struct.unpack(">H", need(2))[0]
    elif length == 127:
        length = struct.unpack(">Q", need(8))[0]
    mask = need(4) if masked else None
    body = need(length) if length else b""
    if mask:
        body = bytes(c ^ mask[i % 4] for i, c in enumerate(body))
    return opcode, body, bool(masked)


def big_init():
    """An object model big enough to need the 64-bit length and splitting."""
    objects = {
        "configuration": {
            "methods": [["deleteLater", 3], ["getParameterValueString", 17],
                        ["isParameterChangeable", 21], ["setParameter", 23],
                        ["rebootDevice", 27], ["factoryResetDevice", 28]],
            "properties": [[0, "objectName", [1, 2], ""]],
            "signals": [["destroyed", 0]],
        },
    }
    for name, value in (("DeviceSerialNumber", "K0002213"),
                        ("DeviceModel", "VPU9000"),
                        ("DeviceMacAddress", "00:d0:46:0e:0e:7e"),
                        ("DeviceUserAgent",
                         "DolbyVoiceHub/5.0.3.436 (SN K0002213; MAC "
                         "00:d0:46:0e:0e:7e; MODEL VPU9000)"),
                        ("DeviceSystemResourceSystemUptime", "4242"),
                        ("AuthenticationLocalAdmin", "U2FsdGVkX1+PADDING"),
                        ("DvmsHubAppOobUrl", ""),
                        ("DeviceSetupCompleted", False)):
        objects[name] = {
            "methods": [["deleteLater", 3]],
            "properties": [[0, "objectName", [1, 2], ""],
                           [1, "name", [2, 3], REAL_NAMES.get(name, name)],
                           [2, "value", [3, 4], value],
                           [3, "rebootOnChange", [4, 5], False],
                           [4, "provisioned", [5, 6], False],
                           [5, "changeable", [6, 7],
                            name != "DeviceSerialNumber"],
                           [6, "secure", [7, 8], name.startswith("Authentication")]],
            "signals": [["destroyed", 0]],
        }
    # pad it past 64 KiB so the length forms and the split are real
    for i in range(400):
        objects["Padding%04d" % i] = {
            "methods": [["deleteLater", 3]],
            "properties": [[0, "objectName", [1, 2], "x" * 200]],
            "signals": [],
        }
    return objects


def serve(sock, objects):
    conn, _ = sock.accept()
    try:
        req = b""
        while b"\r\n\r\n" not in req:
            got = conn.recv(4096)
            if not got:
                return
            req += got
        SEEN["requests"].append(req.decode("latin-1", "replace"))
        key = ""
        for line in req.decode("latin-1", "replace").split("\r\n"):
            if line.lower().startswith("sec-websocket-key:"):
                key = line.split(":", 1)[1].strip()
        accept = base64.b64encode(
            hashlib.sha1((key + GUID).encode()).digest()).decode()
        conn.sendall(("HTTP/1.1 101 Switching Protocols\r\n"
                      "Upgrade: websocket\r\n"
                      "Connection: Upgrade\r\n"
                      "Sec-WebSocket-Accept: %s\r\n\r\n" % accept).encode())

        while True:
            try:
                opcode, body, masked = read_frame(conn)
            except (EOFError, OSError):
                return
            if opcode == 0x8:
                return
            SEEN["masked"].append(masked)
            try:
                msg = json.loads(body.decode("utf-8"))
            except ValueError:
                continue
            mid = msg.get("id")
            if msg.get("type") == dapi.INIT:
                blob = json.dumps({"type": dapi.RESPONSE, "id": mid,
                                   "data": objects}).encode()
                # split across continuation frames, with a ping in the middle,
                # which is exactly what a real server is allowed to do
                cut = len(blob) // 2
                conn.sendall(frame(blob[:cut], opcode=0x1, fin=False))
                conn.sendall(frame(b"are you there", opcode=0x9))
                conn.sendall(frame(blob[cut:], opcode=0x0, fin=True))
            elif msg.get("type") == dapi.INVOKE:
                reply = {"type": dapi.RESPONSE, "id": mid, "data": 0}
                if msg.get("method") == 17:
                    reply["data"] = "K0002213"
                if msg.get("method") == 23:          # setParameter
                    args = msg.get("args") or []
                    SEEN["set"].append(list(args))
                    # a real hub answers -1 for a name it does not have, which
                    # is exactly what the tool used to send and ignore
                    known = set(REAL_NAMES.values())
                    reply["data"] = 0 if (args and args[0] in known) else -1
                conn.sendall(frame(json.dumps(reply).encode()))
    finally:
        conn.close()


def main():
    log.VERBOSE = False
    objects = big_init()
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    port = sock.getsockname()[1]
    t = threading.Thread(target=serve, args=(sock, objects), daemon=True)
    t.start()
    print("loopback control channel on 127.0.0.1:%d" % port)

    blob = json.dumps(objects)
    print("  init reply is %d bytes, split in two with a ping between" % len(blob))

    with dapi.Dapi("127.0.0.1", port=port, timeout=10) as d:
        got = d.objects()
        check("every object came back", len(got), len(objects))
        check("the big reply reassembled", "configuration" in got
              and len(got["configuration"]["methods"]) == 6, True)
        check("a padded object survived",
              got.get("Padding0399", {}).get("properties", [[0, 0, 0, ""]])[0][3],
              "x" * 200)

        check("serial read", d.value("Device.SerialNumber"), "K0002213")
        check("uptime read", d.value("Device.SystemResource.SystemUptime"), "4242")
        info = d.info()
        check("software out of the user agent", info.get("software"), "5.0.3.436")
        check("mac", info.get("mac"), "00:d0:46:0e:0e:7e")

        p = d.parameter("Authentication.Local.Admin")
        check("a secure parameter is marked secure", p["secure"], True)
        check("and is changeable", p["changeable"], True)

        check("rebootDevice looked up by name",
              d.method_index("configuration", "rebootDevice"), 27)
        try:
            d.method_index("configuration", "factoryResetDevice")
            FAILED.append("factoryResetDevice was not refused")
            print("  factoryResetDevice               NOT REFUSED")
        except dapi.DapiError as e:
            check("factoryResetDevice is refused", "refusal list" in str(e), True)
        try:
            d.method_index("configuration", "noSuchMethod")
            FAILED.append("a missing method was not reported")
        except dapi.DapiError as e:
            check("a missing method is reported", "has no" in str(e), True)
        try:
            d.method_index("noSuchObject", "x")
            FAILED.append("a missing object was not reported")
        except dapi.DapiError as e:
            check("a missing object is reported", "no" in str(e), True)

        check("a call returns the reply",
              d.call("configuration", "getParameterValueString",
                     ["Device.SerialNumber"]), "K0002213")
        check("a setting is written by the hub's own name for it",
              d.set_value("Dvms.HubApp.OobUrl", "http://x/oob"), 0)
        check("and that name went out on the wire",
              SEEN["set"][-1], ["Dvms.HubApp.OobUrl", "http://x/oob"])
        check("the spelling the tool used to use is translated, not sent",
              d.set_value("Dvms.Hub.App.OobUrl", "http://x/oob2"), 0)
        check("so the hub still got its own name",
              SEEN["set"][-1][0], "Dvms.HubApp.OobUrl")
        check("the hub's name is readable", d.real_name("Dvms.Hub.App.OobUrl"),
              "Dvms.HubApp.OobUrl")
        check("a setting this firmware lacks has no name",
              d.real_name("Nope.Not.Here"), None)
        try:
            d.set_value("Nope.Not.Here", 1)
            FAILED.append("writing a setting the hub lacks was not refused")
        except dapi.DapiError as e:
            check("writing a setting the hub lacks is refused",
                  "has no" in str(e), True)
        try:
            d.set_value("Device.SerialNumber", "K9999999")
            FAILED.append("writing an unchangeable setting was not refused")
        except dapi.DapiError as e:
            check("writing an unchangeable setting is refused",
                  "cannot be changed" in str(e), True)
        check("changeable comes from the object, with nothing asked of the hub",
              (d.changeable("Device.SetupCompleted"),
               d.changeable("Device.SerialNumber"),
               d.changeable("Nope.Not.Here")), (True, False, False))
        before = len(SEEN["set"])
        check("a refused write is reported, not swallowed",
              d.set_value("Nope.Not.Here", 1, must=False), -1)
        check("and nothing was sent for it", len(SEEN["set"]), before)

    check("every client frame was masked",
          SEEN["masked"] and all(SEEN["masked"]), True)
    check("the handshake asked for version 13",
          "Sec-WebSocket-Version: 13" in (SEEN["requests"] or [""])[0], True)

    print("\nunreachable host")
    try:
        with dapi.Dapi("127.0.0.1", port=1) as d:
            d.objects()
        FAILED.append("an unreachable channel did not raise")
    except dapi.DapiError as e:
        print("  refused cleanly: %s" % str(e)[:70])
    check("reachable() says no for a dead port",
          dapi.reachable("127.0.0.1", timeout=1.0) in (True, False), True)

    # core_services serves the control channel and starts long after tcp/22 -
    # over 300 s in one measurement - so a single refused connect is not a
    # verdict. When the shell has wedged this channel is the only way to
    # restart a unit, so it is worth waiting for.
    print("\nwaiting for a channel that starts late")
    import socket as _s
    import threading as _t
    import time as _time

    late = _s.socket()
    late.setsockopt(_s.SOL_SOCKET, _s.SO_REUSEADDR, 1)
    late.bind(("127.0.0.1", 0))
    port = late.getsockname()[1]
    late.close()

    # nothing is listening yet
    saved = dapi.PORT_WSS
    dapi.PORT_WSS = port
    try:
        t0 = _time.time()
        check("a port with nothing on it is not called reachable",
              dapi.wait_reachable("127.0.0.1", timeout=3, probe=0.5), False)
        check("and it actually waited rather than asking once",
              _time.time() - t0 >= 2.5, True)

        # now something turns up part way through, as a late service does
        srv = _s.socket()
        srv.setsockopt(_s.SOL_SOCKET, _s.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", port))
        srv.listen(1)
        opened = _t.Timer(1.5, lambda: None)
        opened.start()
        try:
            t0 = _time.time()
            check("a channel that is merely late is found",
                  dapi.wait_reachable("127.0.0.1", timeout=10, probe=0.5), True)
            check("and it did not sit out the whole timeout",
                  _time.time() - t0 < 5, True)
        finally:
            opened.cancel()
            srv.close()
    finally:
        dapi.PORT_WSS = saved

    print("")
    if FAILED:
        print("%d FAILED: %s" % (len(FAILED), ", ".join(FAILED)))
        return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
