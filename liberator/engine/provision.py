"""Be the hub's provisioning server, which needs no credentials at all.

A hub looks for its provisioning service on every network bring-up and applies
whatever configuration it is handed. Provisioned parameters override local ones,
and `Authentication.Local.Admin` - the CLI password - is an ordinary parameter,
so a unit whose password nobody knows can be told what its password is.

Discovery, in the order a stock unit tries it:

  * PDS: `Provisioning.Server.Address`, by default `dsetup.bluejeans.com`. Every
    Dolby and BlueJeans domain stopped resolving, so nothing contests an answer,
    but the PDS leg validates TLS, so this only helps when the address is ours.
  * DNS SRV `_dcc._tcp.<domain>` (`_dcc` is the non-secure one) with the domain
    from DHCP. This is the lever on a sealed unit: answer DHCP for Dolby's OUI
    only, hand over a domain and ourselves as the DNS server, then answer the
    SRV query.
  * WPAD through DHCP option 252.

The unit identifies itself in its User-Agent -
`DolbyVoiceHub/5.0.3.436 (SN K0002213; MAC 00:d0:46:0e:0e:7e; MODEL VPU9000)` -
so its serial arrives before anything has been asked of it.

Firmware images are RSA-signed by Dolby and cannot be forged, so no image is
ever offered: the meta always claims the version the unit already runs.
"""
import json
import re
import socket
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import util

# what a provisioning request actually carries:
#   DolbyVoiceHub_SN:K0002213;MAC:00:d0:46:0e:0e:7e;VERSION:5.0.3.436;MODEL:VPU9000
# and the parenthesised form the device's own Device.UserAgent parameter holds:
#   DolbyVoiceHub/5.0.3.436 (SN K0002213; MAC 00:d0:46:0e:0e:7e; MODEL VPU9000)
UA_RES = (
    re.compile(r"SN[:\s]+(?P<sn>\w+).*?MAC[:\s]+(?P<mac>[0-9a-fA-F:]{17})"
               r".*?VERSION[:\s]+(?P<ver>[\d.]+).*?MODEL[:\s]+(?P<model>\w+)", re.I | re.S),
    re.compile(r"DolbyVoiceHub/(?P<ver>[\d.]+)\s*\(SN\s*(?P<sn>\w+);\s*MAC\s*"
               r"(?P<mac>[0-9a-fA-F:]{17});\s*MODEL\s*(?P<model>\w+)", re.I),
)
PATH_MAC_RE = re.compile(r"[-/]([0-9a-fA-F]{12})\.(?:cfg|meta)")
DOLBY_OUI = (0x00, 0xD0, 0x46)


class Seen:
    """What a hub told us about itself while asking for its configuration."""

    def __init__(self):
        self.hubs = {}
        self.lock = threading.Lock()

    def note(self, ip, ua, path):
        m = None
        for rx in UA_RES:
            m = rx.search(ua or "")
            if m:
                break
        with self.lock:
            h = self.hubs.setdefault(ip, {"host": ip, "requests": 0})
            h["requests"] += 1
            h["last"] = time.time()
            h["last_path"] = path
            if m:
                h.update(serial=m.group("sn").upper(), mac=m.group("mac").lower(),
                         model=m.group("model").upper(), software=m.group("ver"))
            # the unit names its own config file after its MAC, so the request
            # path identifies it even when the User-Agent says nothing
            p = PATH_MAC_RE.search(path or "")
            if p and not h.get("mac"):
                raw = p.group(1).lower()
                h["mac"] = ":".join(raw[i:i + 2] for i in range(0, 12, 2))
        return self.hubs[ip]


class _Pds(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    server_version = "dvh-pds/1"

    def log_message(self, *a):
        pass

    def _json(self, obj, code=200):
        body = json.dumps(obj, indent=2).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass

    def do_GET(self):
        s = self.server.pds
        ip = self.client_address[0]
        path = self.path.split("?", 1)[0]
        ua = self.headers.get("User-Agent", "")
        hub = s.seen.note(ip, ua, path)
        tag = hub.get("serial") or ip
        low = path.lower()

        if low.rstrip("/") in ("/discover", "/authenticate", "/oobdone"):
            util.info("PDS %s from %s" % (path, tag))
            self._json({"provisioning_service_type": "normal",
                        "provisioning_server": "http://%s:%d/" % (s.advertise, s.port),
                        "status": "SUCCESS"})
        elif "firmware.meta" in low or "host.meta" in low:
            # claim the version it already runs, so it never asks for an image
            self._json({"version": hub.get("software", "0.0.0.0"), "size": 0})
        elif low.endswith(".cfg") and "app" in low:
            params = s.parameters(hub)
            util.ok("%s is fetching the configuration we chose for it (%s)"
                    % (tag, ", ".join(sorted(params)) or "nothing, which clears what we pushed"))
            util.debug("%s User-Agent: %s" % (tag, ua or "(none)"))
            self._json(params)
            s.pushed.add(ip)
        elif low.endswith(".cfg") or low.endswith(".meta"):
            util.info("%s asked for %s" % (tag, path))
            self._json({"certificates": [], "cfg_files": ["dvcp-app.cfg"],
                        "directory_file": ""})
        else:
            util.debug("%s GET %s (%s)" % (tag, path, ua[:80]))
            self._json({"status": "SUCCESS"})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        util.debug("POST %s (%d bytes): %s" % (self.path, len(body), body[:200]))
        self._json({"status": "SUCCESS"})


class Pds:
    """The provisioning HTTP server."""

    def __init__(self, port=80, password=None, extra=None, bind="0.0.0.0", advertise=None):
        self.port = port
        self.password = password
        self.extra = extra or {}
        self.seen = Seen()
        self.pushed = set()
        self.advertise = advertise or "0.0.0.0"
        self.httpd = ThreadingHTTPServer((bind, port), _Pds)
        self.httpd.pds = self
        self.httpd.daemon_threads = True
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def parameters(self, hub):
        """The configuration handed to a hub that asks."""
        params = dict(self.extra)
        if self.password:
            params["Authentication.Local.Admin"] = self.password
        return params

    def __enter__(self):
        self._thread.start()
        util.info("provisioning server on :%d" % self.port)
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()
        return False

    def wait_for_hub(self, timeout=600, host=None):
        """Wait until a hub has fetched the configuration. Returns its facts."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            with self.seen.lock:
                for ip in list(self.pushed):
                    if host in (None, ip):
                        return dict(self.seen.hubs[ip])
            time.sleep(1.0)
        return None


# --------------------------------------------------------------------- DNS
class Dns(threading.Thread):
    """Answer just enough DNS for a hub to find us: A, SRV and wpad.

    Everything resolves to us, which is safe only on a segment where the only
    client is the hub. A record for any name, SRV for `_dcc._tcp.<domain>`.
    """

    daemon = True

    def __init__(self, advertise, port=53, http_port=80, bind="0.0.0.0"):
        super().__init__()
        self.advertise = advertise
        self.http_port = http_port
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((bind, port))
        self.stop = False

    @staticmethod
    def _name(buf, off):
        parts = []
        while True:
            n = buf[off]
            if n == 0:
                return ".".join(parts), off + 1
            if n & 0xC0:
                return ".".join(parts), off + 2
            parts.append(buf[off + 1:off + 1 + n].decode("ascii", "replace"))
            off += 1 + n

    @staticmethod
    def _encode(name):
        out = b""
        for label in name.split("."):
            if label:
                out += bytes([len(label)]) + label.encode()
        return out + b"\0"

    def run(self):
        while not self.stop:
            try:
                data, peer = self.sock.recvfrom(2048)
            except OSError:
                return
            try:
                self.sock.sendto(self.answer(data), peer)
            except OSError:
                pass

    def answer(self, q):
        tid = q[0:2]
        qname, off = self._name(q, 12)
        qtype, qclass = struct.unpack(">HH", q[off:off + 4])
        question = q[12:off + 4]
        util.info("DNS query %s type %d" % (qname, qtype))
        if qtype == 33:  # SRV
            target = self._encode("prov." + qname.split("._tcp.", 1)[-1] if "._tcp." in qname
                                  else "prov")
            rdata = struct.pack(">HHH", 0, 0, self.http_port) + target
            rr = self._encode(qname) + struct.pack(">HHIH", 33, 1, 30, len(rdata)) + rdata
        elif qtype in (1, 255):  # A, ANY
            rdata = socket.inet_aton(self.advertise)
            rr = self._encode(qname) + struct.pack(">HHIH", 1, 1, 30, 4) + rdata
        else:
            # answering an AAAA or anything else with an A record would be a
            # malformed reply; say "no such record of that type" instead
            return tid + struct.pack(">HHHHH", 0x8180, 1, 0, 0, 0) + question
        return tid + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0) + question + rr


# -------------------------------------------------------------------- DHCP
class Dhcp(threading.Thread):
    """Answer DHCP for Dolby's OUI only, and leave every other client alone.

    The offer hands over the DNS server and domain name, which is what makes the
    hub run its SRV lookup against us, plus option 252 for WPAD.
    """

    daemon = True
    MAGIC = b"\x63\x82\x53\x63"

    def __init__(self, advertise, pool_start, netmask, router=None, domain="dvh.local",
                 http_port=80, bind="0.0.0.0", lease=3600, oui=DOLBY_OUI):
        super().__init__()
        self.advertise = advertise
        self.pool = pool_start
        self.netmask = netmask
        self.router = router or advertise
        self.domain = domain
        self.http_port = http_port
        self.lease = lease
        self.oui = oui
        self.offered = {}
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        self.sock.bind((bind, 67))
        self.stop = False

    def _next_ip(self, mac):
        if mac in self.offered:
            return self.offered[mac]
        base = struct.unpack(">I", socket.inet_aton(self.pool))[0]
        ip = socket.inet_ntoa(struct.pack(">I", base + len(self.offered)))
        self.offered[mac] = ip
        return ip

    def run(self):
        while not self.stop:
            try:
                data, peer = self.sock.recvfrom(2048)
            except OSError:
                return
            try:
                reply, mac = self.build(data)
            except (struct.error, IndexError, ValueError):
                continue
            if reply is None:
                continue
            util.ok("DHCP answered %s with %s (domain %s, dns %s)"
                    % (mac, self.offered.get(mac), self.domain, self.advertise))
            try:
                self.sock.sendto(reply, ("255.255.255.255", 68))
            except OSError:
                pass

    def build(self, pkt):
        if len(pkt) < 240 or pkt[236:240] != self.MAGIC:
            return None, None
        chaddr = pkt[28:34]
        mac = ":".join("%02x" % b for b in chaddr)
        if tuple(chaddr[:3]) != tuple(self.oui):
            util.debug("ignoring DHCP from %s, not a Dolby address" % mac)
            return None, mac
        msg_type = None
        i = 240
        while i < len(pkt) and pkt[i] != 255:
            if pkt[i] == 0:
                i += 1
                continue
            code, ln = pkt[i], pkt[i + 1]
            if code == 53:
                msg_type = pkt[i + 2]
            i += 2 + ln
        if msg_type not in (1, 3):  # DISCOVER, REQUEST
            return None, mac
        ip = self._next_ip(mac)
        out = bytearray(240)
        out[0] = 2
        out[1:3] = bytes([1, 6])
        out[4:8] = pkt[4:8]
        out[16:20] = socket.inet_aton(ip)
        out[20:24] = socket.inet_aton(self.advertise)
        out[28:34] = chaddr
        out[236:240] = self.MAGIC
        wpad = ("http://%s:%d/wpad.dat" % (self.advertise, self.http_port)).encode()
        opts = [
            (53, bytes([2 if msg_type == 1 else 5])),
            (54, socket.inet_aton(self.advertise)),
            (51, struct.pack(">I", self.lease)),
            (1, socket.inet_aton(self.netmask)),
            (3, socket.inet_aton(self.router)),
            (6, socket.inet_aton(self.advertise)),
            (15, self.domain.encode()),
            (252, wpad),
        ]
        for code, val in opts:
            out += bytes([code, len(val)]) + val
        out += b"\xff"
        return bytes(out), mac
