"""The hub's own control channel, which asks for no credentials at all.

The hub's web app talks to a Qt WebChannel. Its own JavaScript calls it
`wss://localhost:12345`, but **it is bound to every interface**, there is no
authentication of any kind, and the page has an explicit branch for being loaded
from a non-local address. Measured on 2026-12-05: tcp/12345 (wss) and tcp/12347
(ws) both answer from the network, and one `init` message returns **507 objects**
- every configuration parameter as its own object, plus `device`,
`configuration`, `authController`, `uiController`, `telephony` and the rest.

What that gives, with nothing but network access:

  * `configuration.rebootDevice()` - restarts the unit. This is the only
    software cure for an epsh that has stopped serving shell sessions, which
    otherwise needs somebody to unplug it. Verified: down in 8 s, back in 47 s.
  * `configuration.getParameter` / `setParameter` - read or change any setting,
    including `Authentication.Local.Admin`, which is returned as the same
    reversible `openssl enc` blob the CLI stores and is marked changeable. So a
    unit whose fleet changed its password does not need the DHCP and DNS
    provisioning push at all.
  * `uiController.restartNetwork` and `startProvisionDiscovery`, which are what
    the provisioning route was reaching for by rebooting the unit.

Protocol (QWebChannel): JSON over the socket. Message types are signal 1,
propertyUpdate 2, init 3, idle 4, debug 5, invokeMethod 6, connectToSignal 7,
disconnectFromSignal 8, setProperty 9, response 10.

**Methods are always looked up by name.** `factoryResetDevice` sits at the index
immediately after `rebootDevice` in the same object, so an index that moved
between builds would be the difference between a restart and a wiped unit. Names
on the refusal list below are never sent, whatever is asked for.
"""
import base64
import json
import os
import re
import socket
import time
import ssl
import struct

from . import log

PORT_WSS = 12345
PORT_WS = 12347

INIT = 3
INVOKE = 6
SET_PROPERTY = 9
RESPONSE = 10

# The only calls whose silence means success. Everything else answers, and a
# call that got no answer is a call sent down a socket that had gone - which
# `Session` exists to retry and never saw, because nothing raised. Measured on
# K0008009 by a second audit pass: a `--syslog` run restarted the hub's GUI,
# which is the process serving this channel, and the first `setParameter` of
# the seven that put its settings back went into the dead socket and
# "succeeded". The unit kept the log address for the rest of the day.
NO_REPLY_IS_FINE = frozenset((
    "rebootDevice", "factoryResetDevice", "factoryResetDeviceNextboot",
    "restartProcess", "restartWale", "restartTale", "startWale", "startTale",
    "killWale", "killTale", "restart", "wake", "sleep",
))

# never sent, whoever asks
FORBIDDEN = frozenset((
    "factoryReset", "factoryResetDevice", "factoryResetDeviceNextboot",
    "resetParameter", "resetParameters", "deauthorize", "deleteLater",
))


class DapiError(Exception):
    pass


def available():
    """Always. The client below is part of the tool, not a dependency."""
    return True


class _Socket:
    """Just enough WebSocket to talk to this one server.

    Written out rather than taken from a library so the control channel works in
    every build with nothing extra to install. It handles what the hub actually
    does and no more: one text channel, no extensions, no compression. The
    pieces that are not optional are all here - client frames must be masked,
    the init reply is about 188 KB so the 16-bit and 64-bit length forms and
    continuation frames are all real, and the server pings.
    """

    TEXT, CONT, CLOSE, PING, PONG = 0x1, 0x0, 0x8, 0x9, 0xA

    def __init__(self, host, port, tls, timeout, path="/"):
        self.timeout = timeout
        self.path = path
        raw = socket.create_connection((host, port), timeout=timeout)
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                ctx.minimum_version = ssl.TLSVersion.TLSv1
            except (AttributeError, ValueError):
                pass
            for suite in ("DEFAULT:@SECLEVEL=0", "ALL:@SECLEVEL=0", "DEFAULT"):
                try:
                    ctx.set_ciphers(suite)
                    break
                except ssl.SSLError:
                    continue
            raw = ctx.wrap_socket(raw, server_hostname=host)
        self.sock = raw
        self.sock.settimeout(timeout)
        self._buf = b""
        self._handshake(host, port, path)

    def _handshake(self, host, port, path="/"):
        key = base64.b64encode(os.urandom(16)).decode()
        req = ("GET %s HTTP/1.1\r\n" % path +
               "Host: %s:%d\r\n"
               "Upgrade: websocket\r\n"
               "Connection: Upgrade\r\n"
               "Sec-WebSocket-Key: %s\r\n"
               "Sec-WebSocket-Version: 13\r\n"
               "\r\n" % (host, port, key))
        self.sock.sendall(req.encode())
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise DapiError("the control channel closed during the handshake")
            head += chunk
            if len(head) > 65536:
                raise DapiError("the control channel sent no usable handshake")
        head, _, rest = head.partition(b"\r\n\r\n")
        first = head.split(b"\r\n", 1)[0].decode("latin-1")
        if "101" not in first:
            raise DapiError("the control channel refused the upgrade: %s" % first)
        self._buf = rest

    def _read(self, n):
        while len(self._buf) < n:
            try:
                chunk = self.sock.recv(65536)
            except DapiError:
                raise
            except Exception as e:
                raise DapiError("the control channel went away while reading: %s" % e)
            if not chunk:
                raise DapiError("the control channel closed")
            self._buf += chunk
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def _frame(self):
        b0, b1 = self._read(2)
        fin, opcode = b0 & 0x80, b0 & 0x0F
        masked, length = b1 & 0x80, b1 & 0x7F
        if length == 126:
            length = struct.unpack(">H", self._read(2))[0]
        elif length == 127:
            length = struct.unpack(">Q", self._read(8))[0]
        if length > 64 * 1024 * 1024:
            raise DapiError("the control channel sent an implausible %d-byte frame" % length)
        mask = self._read(4) if masked else None
        payload = self._read(length) if length else b""
        if mask:
            payload = bytes(c ^ mask[i % 4] for i, c in enumerate(payload))
        return bool(fin), opcode, payload

    def send(self, text):
        data = text.encode("utf-8")
        mask = os.urandom(4)
        body = bytes(c ^ mask[i % 4] for i, c in enumerate(data))
        n = len(data)
        if n < 126:
            head = struct.pack("!BB", 0x80 | self.TEXT, 0x80 | n)
        elif n < (1 << 16):
            head = struct.pack("!BBH", 0x80 | self.TEXT, 0x80 | 126, n)
        else:
            head = struct.pack("!BBQ", 0x80 | self.TEXT, 0x80 | 127, n)
        try:
            self.sock.sendall(head + mask + body)
        except Exception as e:
            # ssl raises its own errors here, and on Windows a connection the
            # hub has already closed comes back as FileNotFoundError - neither
            # of which any caller of this module is watching for.
            raise DapiError("the control channel would not take the message: %s" % e)

    def recv(self):
        """One complete text message, reassembling continuation frames."""
        parts = []
        while True:
            fin, opcode, payload = self._frame()
            if opcode == self.PING:
                mask = os.urandom(4)
                body = bytes(c ^ mask[i % 4] for i, c in enumerate(payload))
                self.sock.sendall(struct.pack("!BB", 0x80 | self.PONG,
                                              0x80 | len(payload)) + mask + body)
                continue
            if opcode == self.PONG:
                continue
            if opcode == self.CLOSE:
                raise DapiError("the control channel hung up")
            parts.append(payload)
            if fin:
                return b"".join(parts).decode("utf-8", "replace")

    def settimeout(self, t):
        self.sock.settimeout(t)

    def close(self):
        try:
            self.sock.sendall(struct.pack("!BB", 0x80 | self.CLOSE, 0x80)
                              + os.urandom(4))
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


class Dapi:
    """One connection to the hub's WebChannel. Use as a context manager."""

    def __init__(self, host, port=PORT_WSS, timeout=25.0):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.ws = None
        self._objects = None
        self._next = 1
        # core_services closes the connection on some requests - asking
        # `isParameterChangeable` about a parameter it does not have is one -
        # and the failure then lands on whatever is sent next. Remembering it
        # here keeps the blame with the call that caused it.
        self._dead = None

    # ---- plumbing -------------------------------------------------------
    def open(self):
        tls = self.port == PORT_WSS
        url = "%s://%s:%d" % ("wss" if tls else "ws", self.host, self.port)
        try:
            self.ws = _Socket(self.host, self.port, tls, self.timeout)
        except DapiError:
            raise
        except (OSError, ssl.SSLError) as e:
            raise DapiError("could not reach the hub's control channel at %s: %s"
                            % (url, e))
        log.debug("connected to %s" % url)
        return self

    def close(self):
        if self.ws is not None:
            try:
                self.ws.close()
            except Exception:
                pass
            self.ws = None

    def __enter__(self):
        return self.open()

    def __exit__(self, *exc):
        self.close()
        return False

    def _send(self, msg):
        if self._dead:
            raise DapiError("the hub closed the control channel after %s" % self._dead)
        if self.ws is None:
            raise DapiError("the control channel is not open")
        self._next += 1
        msg = dict(msg, id=self._next)
        self.ws.send(json.dumps(msg))
        return self._next

    def _recv(self, want_id, timeout=None):
        """The response with this id, skipping signals and property updates."""
        self.ws.settimeout(timeout or self.timeout)
        for _ in range(200):
            try:
                raw = self.ws.recv()
            except Exception as e:
                raise DapiError("no reply from the control channel: %s" % e)
            try:
                msg = json.loads(raw)
            except ValueError:
                continue
            if msg.get("type") == RESPONSE and msg.get("id") == want_id:
                return msg
        raise DapiError("the control channel never answered message %d" % want_id)

    def _note_dead(self, what):
        if not self._dead:
            self._dead = what

    # ---- the object model -----------------------------------------------
    def objects(self, refresh=False):
        if self._objects is None or refresh:
            mid = self._send({"type": INIT})
            self._objects = self._recv(mid).get("data") or {}
            log.debug("the hub published %d objects" % len(self._objects))
        return self._objects

    def method_index(self, obj, name):
        """The index of a method, by name, refusing anything on the list."""
        if name in FORBIDDEN:
            raise DapiError("%s is on this tool's refusal list and is never called" % name)
        o = self.objects().get(obj)
        if o is None:
            raise DapiError("this hub has no %r object" % obj)
        for m in o.get("methods") or []:
            if isinstance(m, list) and len(m) >= 2 and m[0] == name:
                return m[1]
        raise DapiError("this hub's %s has no %s method" % (obj, name))

    def call(self, obj, name, args=None):
        idx = self.method_index(obj, name)
        log.debug("calling %s.%s (index %d)" % (obj, name, idx))
        mid = self._send({"type": INVOKE, "object": obj, "method": idx,
                          "args": list(args or [])})
        try:
            return self._recv(mid, timeout=10).get("data")
        except DapiError:
            self._note_dead("%s.%s" % (obj, name))
            if name in NO_REPLY_IS_FINE:
                # these really do take the unit or the channel down
                return None
            raise

    # ---- parameters -----------------------------------------------------
    @staticmethod
    def object_for(parameter):
        """`Authentication.Local.Admin` -> `AuthenticationLocalAdmin`.

        The same mapping the page's own ConfigConstants does: the object name is
        the parameter name with the dots taken out.
        """
        return parameter.replace(".", "")

    def published(self, name):
        """Everything the hub publishes about one setting, keyed by property.

        The hub spells out its own `name`, and whether the setting is
        `changeable`, already `provisioned`, `secure`, and whether changing it
        needs a reboot. Reading that is always better than this tool believing
        it knows, which is how a whole parameter name came to be wrong.
        """
        return self.parameter(name)

    def real_name(self, name):
        """What this firmware calls the setting, or None if it has no such one.

        An object is found by the name with the dots removed, so
        `Dvms.Hub.App.OobUrl` and `Dvms.HubApp.OobUrl` find the same object -
        and only one of them is a name the hub will accept in a write.
        """
        p = self.parameter(name)
        if p is None:
            return None
        return p.get("name") or name

    def parameter(self, name):
        """Everything the hub publishes about one setting, or None."""
        o = self.objects().get(self.object_for(name))
        if o is None:
            return None
        out = {}
        for p in o.get("properties") or []:
            if isinstance(p, list) and len(p) >= 4:
                out[p[1]] = p[3]
        return out

    def value(self, name):
        p = self.parameter(name)
        return None if p is None else p.get("value")

    def set_value(self, name, value, must=True):
        """Change a setting, by the name the hub itself publishes for it.

        `must` off returns the hub's status code instead of raising, for a
        caller that has a second way to try.
        """
        real = self.real_name(name)
        if real is None:
            if must:
                raise DapiError("this hub has no %s setting" % name)
            return -1
        p = self.parameter(name) or {}
        if p.get("changeable") is False and must:
            raise DapiError("this hub says %s cannot be changed" % real)
        rc = self.call("configuration", "setParameter", [real, value])
        if must and rc != 0:
            raise DapiError("the hub refused %s (%s)" % (real, _rc(rc)))
        return rc

    def read_back(self, name):
        """What the hub holds for this setting, asked afresh.

        The object model is built when a connection opens, so the only way to
        see a value this connection has changed is a new one.
        """
        with Dapi(self.host, port=self.port, timeout=self.timeout) as d:
            return d.value(name)

    def changeable(self, name):
        """Whether this setting can be written.

        Read from the object the hub publishes, never asked as a question:
        `isParameterChangeable` about a parameter this firmware does not have
        is answered by closing the connection.
        """
        p = self.parameter(name)
        return bool(p and p.get("changeable"))

    # ---- what the tool actually wants -----------------------------------
    INFO = (
        ("serial", "Device.SerialNumber"),
        ("model", "Device.Model"),
        ("mac", "Device.MacAddress"),
        ("user_agent", "Device.UserAgent"),
        ("app_version", "Device.AppVersion"),
        ("hostname", "Network.HostName"),
        ("ip", "Network.IpAddress"),
        ("devtools", "Device.PowerUser.DevToolsEnabled"),
        # Which browser build this is, which is what says where it keeps its
        # switch file. 72 and 67 are the two generations seen.
        ("wae", "Device.WAEVersion"),
        ("uptime", "Device.SystemResource.SystemUptime"),
        ("ssh", "Network.Services.SSHEnabled"),
    )

    def info(self):
        """Everything worth knowing about the unit, with no credentials.

        This is what makes the certificate optional: the serial the power user
        key is computed from is right here, along with the software version that
        otherwise needed the provisioning route or a CLI login.
        """
        out = {}
        for key, param in self.INFO:
            out[key] = self.value(param)
        ua = out.get("user_agent") or ""
        m = re.search(r"DolbyVoiceHub/(?P<ver>[\d.]+)", str(ua))
        if m:
            out["software"] = m.group("ver")
        return out

    def set_cli_password(self, password):
        """Set `Authentication.Local.Admin`, the password epsh asks for.

        This is the whole sealed-unit answer. A unit whose fleet changed its
        password used to need a DHCP server, a DNS server, a fake provisioning
        service and somebody to power-cycle the box to make it ask; it needs
        none of that, because this parameter is writable by anyone who can reach
        the unit. Verified on 2026-12-05: set to 1739, epsh then accepted 1739.

        The hub stores it encrypted with its own device key, so the plaintext
        that was there before cannot be read back or put back. Changing it is
        therefore one-way, and the caller must say so out loud.
        """
        rc = self.call("configuration", "setParameter",
                       ["Authentication.Local.Admin", password])
        if rc not in (0, None):
            raise DapiError("the hub refused the new CLI password (%s)" % _rc(rc))
        return True

    # ---- the one we came for --------------------------------------------
    def reboot(self):
        """Restart the unit. Nothing is authenticated, so nothing is needed."""
        self.call("configuration", "rebootDevice")
        return True


class Session:
    """One connection, reused across a run of calls and reopened if dropped.

    The hub charges 188 KB of object model for every connection, so a function
    making eight calls should not make eight of them. Each call is still safe
    on its own: if the channel has gone - core_services closes it on some
    requests - the call is tried once more on a fresh one, which is what the
    old connect-per-call did implicitly.
    """

    def __init__(self, host, timeout=25.0):
        self.host = host
        self.timeout = timeout
        self._d = None

    def _live(self):
        d = self._d
        if d is None or d.ws is None or d._dead:
            self.close()
            self._d = Dapi(self.host, timeout=self.timeout).open()
        return self._d

    def _try(self, name, *a, **kw):
        try:
            return getattr(self._live(), name)(*a, **kw)
        except DapiError:
            # the hub dropped the channel; one fresh attempt, then it is real
            self.close()
            return getattr(self._live(), name)(*a, **kw)

    def value(self, name):
        return self._try("value", name)

    def real_name(self, name):
        return self._try("real_name", name)

    def parameter(self, name):
        return self._try("parameter", name)

    def changeable(self, name):
        return self._try("changeable", name)

    def set_value(self, name, value, must=True):
        return self._try("set_value", name, value, must=must)

    def set_and_confirm(self, name, value, tries=2):
        """Write a setting and read it back on a fresh connection.

        `setParameter` answers 0 to values it then throws away: measured on
        K0008009, every one of DETRC, TRACE, DEBUG, INFO_VERBOSE3 and
        INFO_VERBOSE1 replied 0 and the hub logged `Validation of parameter
        Logging.Level.WAE failed, error is Invalid Enum value` - so every
        `--syslog` capture this tool has ever taken was at the unit's default
        levels while the run said it had turned them up. A reply is not a
        result; only a read-back is, and it has to be on a new connection
        because the object model is built when one opens.

        Returns True when the hub holds the value afterwards.
        """
        for i in range(tries):
            try:
                self.set_value(name, value, must=False)
            except Exception as e:
                log.debug("%s = %r: %s" % (name, value, e))
            try:
                got = self._live().read_back(name)
            except Exception as e:
                log.debug("could not read %s back: %s" % (name, e))
                return False
            if got == value or str(got) == str(value):
                return True
            log.debug("%s reads back %r, not %r (try %d of %d)"
                      % (name, got, value, i + 1, tries))
        return False

    def call(self, obj, method, args=None):
        return self._try("call", obj, method, args)

    def objects(self, refresh=False):
        return self._try("objects", refresh)

    def info(self):
        return self._try("info")

    def close(self):
        if self._d is not None:
            try:
                self._d.close()
            except Exception:
                pass
            self._d = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


RC = {0: "OK", -1: "no such parameter", -2: "not writable", -3: "invalid value"}


def _rc(code):
    return RC.get(code, "status %s" % (code,))


def wait_reachable(host, timeout=180.0, probe=3.0, on_wait=None):
    """Wait for the control channel to start listening. True if it did.

    One probe is not a fair test. `core_services` serves this channel and comes
    up long after tcp/22 does - measured once at over 300 s - so a unit that is
    still starting, or that has just restarted its own services, fails a single
    connect and passes the next one. Worth waiting for, because it is the only
    way to restart a unit whose shell has stopped answering.
    """
    end = time.time() + timeout
    said = 0.0
    while time.time() < end:
        if reachable(host, timeout=probe):
            return True
        left = end - time.time()
        if on_wait and time.time() - said >= 20:
            said = time.time()
            on_wait(max(0, int(left)))
        time.sleep(2.0)
    return reachable(host, timeout=probe)


# Where a unit records that this tool unlocked it. One of four free-text
# fields the firmware publishes for a deployment to use as it likes:
# writable and readable with no credentials, empty on a stock unit, and it
# survives a reboot - all measured on K0008009. It exists so a scan can
# tell a done unit from a stock one without logging in.
#
# Nothing this tool DOES is ever decided by it. `stockcheck` and the flash
# itself stay the authority, because anyone on the network can write this
# field: a forged or stale mark may mislead a person and must never be
# able to change what the program does.
MARK_FIELD = "Dvms.Custom.Parameter4"
MARK_PREFIX = "dolby-liberace unlocked"


def read_mark(host, timeout=8.0):
    """What a unit says was done to it, or None."""
    try:
        with Dapi(host, timeout=timeout) as d:
            return d.value(MARK_FIELD) or None
    except Exception as e:
        log.debug("%s: could not read %s: %s" % (host, MARK_FIELD, e))
        return None


def write_mark(host, text, timeout=8.0, tries=3, wait=0.0):
    """Record it and read it back. Returns what the unit holds after.

    The hub applies a write a moment after it answers it, and a
    connection opened straight afterwards is served the object list from
    before it - so a single read back says the write failed when it did
    not. Measured on K0008009; read more than once before believing it.

    `wait` is how long to wait for the control channel before trying at all.
    A run that has just restarted the unit is served tcp/22 in about 35 s and
    core_services minutes later, and this was then written into a refused
    connection and quietly lost - on every unit that arrived with BIOS Lock
    on, which is every unit this tool is for.
    """
    if wait and not answers(host, timeout=3.0):
        log.info("waiting up to %ds for the unit's control channel, so it can "
                 "be marked" % int(wait))
        if not wait_usable(host, timeout=wait):
            log.debug("%s: no control channel, so %s was not written"
                      % (host, MARK_FIELD))
            return None
    # More than one attempt. A channel that has just come back accepts the
    # connection and refuses the write for a few seconds after it - measured
    # on K0008009 on 2026-12-09, where a single attempt lost the mark on a
    # unit that took it happily eight seconds later.
    wrote = False
    for i in range(tries):
        if i:
            time.sleep(4.0)
        try:
            with Dapi(host, timeout=timeout) as d:
                d.set_value(MARK_FIELD, text)
            wrote = True
            break
        except Exception as e:
            log.debug("%s: %s would not take a mark (try %d of %d): %s"
                      % (host, MARK_FIELD, i + 1, tries, e))
    if not wrote:
        return None
    want = text or None
    got = None
    for i in range(tries):
        if i:
            time.sleep(2.0)
        got = read_mark(host, timeout=timeout)
        if got == want:
            return got
    return got


def answers(host, timeout=8.0):
    """Does the channel actually serve its object model, not merely accept?

    A TCP connect says a socket is listening. It does not say the thing behind
    it is ready: measured on K0008009 on 2026-12-09, `reachable` was true two
    seconds after core_services came back and the very next `setParameter`
    was refused. Anything that has to *write* a setting - the mark, the splash
    screen, the log settings going back - wants this instead.
    """
    if not reachable(host, timeout=min(timeout, 3.0)):
        return False
    try:
        with Dapi(host, timeout=timeout) as d:
            return bool(d.objects())
    except Exception as e:
        log.debug("%s: the control channel is listening but not serving: %s"
                  % (host, str(e)[:120]))
        return False


def wait_usable(host, timeout=60.0, probe=8.0):
    """Wait until the channel serves its object model. True if it did."""
    end = time.time() + timeout
    while True:
        if answers(host, timeout=probe):
            return True
        if time.time() >= end:
            return False
        time.sleep(3.0)


def reachable(host, timeout=3.0):
    """Is the control channel listening? Cheap enough to check before using."""
    s = socket.socket()
    s.settimeout(timeout)
    try:
        s.connect((host, PORT_WSS))
        return True
    except OSError:
        return False
    finally:
        s.close()
