"""Find Dolby Voice Hubs on the segment and name them, with no credentials.

**A hub is a Dolby hardware address with one of its ports open.** Nothing else
has both: the OUI 00:D0:46 is registered to Dolby, and a device carrying it that
answers on 22, 443 or 22333 is a Voice Hub. That is the whole test, and it is
deliberately the whole test - a scanner that demands more ends up refusing to
touch units whose certificate it could not read.

The TLS certificate is still read when it is there, because it names the model
and the serial that the power user key is computed from
(``CN = VPU9000-K0002213``), which saves asking the hub later. It is not
required: the serial also comes from the CLI once logged in, and the
``Device.UserAgent`` parameter repeats it with the MAC and the software version.

The SSH banner is recorded and never used to decide. Measured on one ordinary
home network: two unrelated devices answered with dropbear 2016.74, the hub's
exact version, and two cameras with a later one.

This is the Linux-only original made portable. Three things needed replacing:

  * reading the certificate subject no longer shells out to ``openssl``, which
    Windows does not have. ``getpeercert()`` returns ``{}`` when verification is
    off, which is why that was done; ``cryptography`` parses the DER directly
    and is already present as a paramiko dependency;
  * the hardware address comes from ``arp -a`` on Windows and ``ip neigh`` on
    Linux, matched by shape so the parse does not depend on the console
    language;
  * the local subnets come from ``GetIpAddrTable`` on Windows, which hands over
    address and mask as plain numbers, rather than parsing ``ipconfig``.
"""
import ctypes
import re
import socket
import ssl
import warnings
import struct
import subprocess
import sys

from cryptography import x509
from cryptography.x509.oid import NameOID

from . import log

# The block every unit seen so far uses. Kept as a tuple because a vendor is
# not limited to one, and a hub on a block not listed here is still recognised
# by its certificate or by its control channel - see `identify`.
DOLBY_OUI = ("00:d0:46",)
CERT_PORTS = (443, 22333)
# tcp/12345 is the control channel. It was missing from this list, so a unit
# with ssh shut was invisible to a sweep even though it was answering happily
# on the one port that needs no credentials at all.
CONTROL_PORT = 12345
HUB_PORTS = (22, 443, 22333, CONTROL_PORT)
# `VPU9000-K0005169` and the like. The model part is not pinned to "VPU", so a
# renamed line still matches as long as the shape holds.
# Anchored, and case-sensitive on the serial's letter. Unanchored and
# case-insensitive it matched `esx01-a1`, `web01-b2.example.com`,
# `NAS542-B1234` and `WIN10-A1B2C3`, so any such host with 443 open was listed
# as a hub with a serial - and found units start ticked.
CN_RE = re.compile(r"\A([A-Z]{2,8}\d{2,6})-([A-Z]\d{6,9})\Z")
SERIAL_RE = re.compile(r"^([A-Z]*)(\d+)$", re.I)
MAC_RE = re.compile(r"([0-9a-f]{2}(?:[:-][0-9a-f]{2}){5})", re.I)

WINDOWS = sys.platform.startswith("win")


def _nossl():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1
    except (AttributeError, ValueError):
        pass
    # the hub's lighttpd is from 2018: it needs the old ciphers modern
    # distributions retired
    for suite in ("DEFAULT:@SECLEVEL=0", "ALL:@SECLEVEL=0", "DEFAULT"):
        try:
            ctx.set_ciphers(suite)
            break
        except ssl.SSLError:
            continue
    return ctx


def cert_der(host, port, timeout=5.0):
    """The DER certificate `host:port` presents, or None."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with _nossl().wrap_socket(raw, server_hostname=host) as s:
                return s.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError) as e:
        log.debug("%s:%d TLS: %s" % (host, port, e))
        return None


def cert_subject(der):
    """(subject string, every CN in it). Nothing is assumed about the order.

    Every hub's certificate has a serial number of zero, which RFC 5280 forbids,
    so the library warns about it - in the middle of a scan, where it reads as
    something being wrong with this tool. The warning is caught and noted in the
    debug log instead. If a future release turns it into an error, the `except`
    below already covers that: a hub is identified by its hardware address and
    an open port, and the certificate only ever confirmed what it said.
    """
    try:
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            cert = x509.load_der_x509_certificate(der)
        for w in caught:
            log.debug("certificate: %s" % w.message)
    except Exception as e:
        log.debug("certificate did not parse: %s" % e)
        return None, []
    try:
        subject = cert.subject.rfc4514_string()
    except Exception:
        subject = None
    cns = [a.value for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
           if isinstance(a.value, str)]
    return subject, cns


def ssh_banner(host, port=22, timeout=4.0):
    """The server's SSH identification string, which names dropbear."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            out = b""
            while not out.endswith(b"\n") and len(out) < 256:
                c = s.recv(1)
                if not c:
                    break
                out += c
            return out.strip().decode("utf-8", "replace") or None
    except OSError as e:
        log.debug("%s:%d banner: %s" % (host, port, e))
        return None


def identify(host, want_cert=True):
    """Everything about `host` that needs no credentials at all."""
    out = {"host": host, "ports": [], "model": None, "serial": None,
           "serial_id": None, "mac": None, "cert_subject": None,
           "ssh_banner": None, "why": None}
    for port in HUB_PORTS:
        if tcp_open(host, port):
            out["ports"].append(port)

    out["mac"] = mac_of(host)
    dolby = is_dolby_mac(out["mac"])
    if dolby and out["ports"]:
        out["is_hub"] = True
        out["why"] = "Dolby OUI %s with tcp/%s open" % (
            out["mac"], ",".join(str(p) for p in out["ports"]))
    else:
        out["is_hub"] = False

    # A unit whose MAC is on a block this tool has not seen is still a unit.
    # The control channel names the device with no credentials, which is a
    # better test than a vendor prefix and survives new hardware.
    if not out["is_hub"] and CONTROL_PORT in out["ports"]:
        told = _ask_control_channel(host)
        if told:
            out["is_hub"] = True
            out["why"] = ("its control channel on %d names it: %s"
                          % (CONTROL_PORT, told))

    if not (out["is_hub"] or want_cert):
        return out

    for port in CERT_PORTS:
        if port not in out["ports"]:
            continue
        der = cert_der(host, port)
        if not der:
            continue
        subject, cns = cert_subject(der)
        hit = next((CN_RE.search(cn) for cn in cns if CN_RE.search(cn)), None)
        if subject:
            out["cert_subject"] = subject
        if hit:
            out["model"], out["serial"] = hit.group(1).upper(), hit.group(2).upper()
            out["serial_id"] = serial_id(out["serial"])
            # a unit on another segment has no entry in the neighbour table, so
            # its certificate is the only thing left to go on
            if not out["is_hub"]:
                out["is_hub"] = True
                out["why"] = "certificate on %d names %s-%s" % (
                    port, out["model"], out["serial"])
            break

    if out["is_hub"] and 22 in out["ports"]:
        out["ssh_banner"] = ssh_banner(host)
    if out["is_hub"] and CONTROL_PORT in out["ports"]:
        out["mark"] = unlock_mark(host)
    return out


def unlock_mark(host, timeout=6.0):
    """What a unit records about having been unlocked, or None.

    Read with no credentials, which is the whole point: a scan can say
    which units are already done without a shell session on any of them.
    It is what the last run wrote, not a reading of the flash, so it is
    shown to a person and never acted on.
    """
    from . import dapi
    v = dapi.read_mark(host, timeout=timeout)
    if not v or not v.startswith(dapi.MARK_PREFIX):
        return None
    return v


def _ask_control_channel(host, timeout=6.0):
    """What the unit's own control channel says it is, or None.

    No credentials are needed for this, and it does not depend on who made the
    network chip or what the product is called this year - only on the object
    model these units publish.
    """
    try:
        from . import dapi
        if not dapi.reachable(host, timeout=3.0):
            return None
        with dapi.Dapi(host, timeout=timeout) as d:
            objs = d.objects()
        wanted = ("DeviceSerialNumber", "configuration", "device")
        if sum(1 for w in wanted if w in objs) < 2:
            return None
        return "%d objects including %s" % (
            len(objs), ", ".join(w for w in wanted if w in objs))
    except Exception as e:
        log.debug("%s control channel: %s" % (host, e))
        return None


def serial_id(serial):
    """'K0002213' -> 2213, the number the CLI calls the device serial ID."""
    if not serial:
        return None
    m = SERIAL_RE.match(serial.strip())
    return int(m.group(2)) if m else None


def is_dolby_mac(mac):
    return bool(mac) and mac.lower().startswith(DOLBY_OUI)


def tcp_open(host, port, timeout=2.0):
    s = socket.socket()
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def _run(cmd, timeout=5):
    kw = {}
    if WINDOWS:
        kw["creationflags"] = 0x08000000   # CREATE_NO_WINDOW
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           errors="replace", **kw)
    except (OSError, subprocess.SubprocessError) as e:
        log.debug("%s: %s" % (cmd[0], e))
        return ""
    return p.stdout or ""


def mac_of(host):
    """The hardware address from the OS neighbour table, if it is there.

    Matched by shape rather than by column name: ``arp -a`` prints its headings
    in the console language, and the address is the only thing on the line that
    looks like six hex pairs.
    """
    if WINDOWS:
        text = _run(["arp", "-a", host])
        for line in text.splitlines():
            if host not in line:
                continue
            m = MAC_RE.search(line)
            if m:
                return m.group(1).replace("-", ":").lower()
        return None
    text = _run(["ip", "neigh", "show", host])
    m = re.search(r"lladdr\s+([0-9a-f:]{17})", text, re.I)
    return m.group(1).lower() if m else None


def _subnets_windows():
    """(address, prefix) for every IPv4 address, from GetIpAddrTable."""
    class Row(ctypes.Structure):
        _fields_ = [("addr", ctypes.c_uint32), ("index", ctypes.c_uint32),
                    ("mask", ctypes.c_uint32), ("bcast", ctypes.c_uint32),
                    ("reasm", ctypes.c_uint32), ("unused", ctypes.c_ushort),
                    ("type", ctypes.c_ushort)]

    iphlpapi = ctypes.WinDLL("iphlpapi.dll")
    size = ctypes.c_ulong(0)
    iphlpapi.GetIpAddrTable(None, ctypes.byref(size), False)
    if not size.value:
        return []
    buf = ctypes.create_string_buffer(size.value)
    if iphlpapi.GetIpAddrTable(buf, ctypes.byref(size), False) != 0:
        return []
    n = struct.unpack_from("<I", buf, 0)[0]
    out = []
    off = 4
    for _ in range(n):
        row = Row.from_buffer_copy(buf[off:off + ctypes.sizeof(Row)])
        off += ctypes.sizeof(Row)
        addr = socket.inet_ntoa(struct.pack("<I", row.addr))
        mask = struct.unpack(">I", struct.pack("<I", row.mask))[0]
        if addr.startswith("127.") or not row.mask:
            continue
        prefix = bin(mask).count("1")
        out.append((addr, prefix))
    return out


def _subnets_linux():
    out = []
    for line in _run(["ip", "-4", "-o", "addr", "show", "scope", "global"]).splitlines():
        m = re.search(r"^\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)", line)
        if m:
            out.append((m.group(2), int(m.group(3))))
    return out


def _primary_address():
    """The address this machine would use to reach the network, /24 assumed."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))      # reserved documentation range, no traffic
        return [(s.getsockname()[0], 24)]
    except OSError:
        return []
    finally:
        s.close()


def local_subnets():
    try:
        out = _subnets_windows() if WINDOWS else _subnets_linux()
    except Exception as e:
        log.debug("could not list interfaces: %s" % e)
        out = []
    out = [(a, p) for a, p in out if p < 31 and not a.startswith(("127.", "169.254."))]
    return out or _primary_address()


def primary_subnet():
    """The one subnet the default route goes out of.

    This machine can easily have nine addresses - VPNs, container bridges, a
    mesh interface - and sweeping all of them would probe networks that are
    nothing to do with the hub, possibly somebody else's. So the default is the
    subnet this machine would actually use to reach the world, and anything
    wider has to be asked for.
    """
    prim = _primary_address()
    if not prim:
        return None
    addr = prim[0][0]
    want = struct.unpack(">I", socket.inet_aton(addr))[0]
    best = None
    for a, p in local_subnets():
        net = struct.unpack(">I", socket.inet_aton(a))[0]
        mask = (0xFFFFFFFF << (32 - p)) & 0xFFFFFFFF
        if (net & mask) == (want & mask) and (best is None or p > best[1]):
            best = (a, p)
    return best or (addr, 24)


def hosts_of(addr, prefix, limit=4096):
    a = struct.unpack(">I", socket.inet_aton(addr))[0]
    mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
    net, bcast = a & mask, (a & mask) | (~mask & 0xFFFFFFFF)
    if bcast - net > limit:
        raise ValueError("%s/%d is too big to sweep" % (addr, prefix))
    return [socket.inet_ntoa(struct.pack(">I", i)) for i in range(net + 1, bcast)]


def describe(h):
    bits = [h["host"]]
    if h.get("model"):
        bits.append("%s-%s" % (h["model"], h["serial"]))
    if h.get("serial_id"):
        bits.append("serial id %d" % h["serial_id"])
    if h.get("mac"):
        bits.append(h["mac"] + (" (Dolby)" if is_dolby_mac(h["mac"]) else ""))
    bits.append("ports " + ",".join(str(p) for p in h.get("ports", [])))
    if h.get("mark"):
        bits.append("ALREADY UNLOCKED (%s)" % mark_date(h["mark"]))
    return "  ".join(bits)


def mark_date(mark):
    """The date out of a unit's mark, for somewhere narrow to print."""
    from . import dapi
    rest = (mark or "")[len(dapi.MARK_PREFIX):].strip()
    return rest.split(" ")[0] if rest else "date unknown"
