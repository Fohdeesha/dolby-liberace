"""Everything about a unit that might explain why a run did not work, in one file.

Built for a unit on 2026 firmware whose agent never arrived. The ordinary log
could not tell "the payload never ran" from "this machine cannot be reached",
and guessing between them sent somebody to check a firewall that was already
open. This collects the facts instead.

It **writes nothing to the unit**: no flash, no settings, no password, and it
does not turn developer mode on. The worst it does is open one shell session and
run read-only commands in it, and shell sessions are the hub's scarcest
resource, so it uses exactly one.

What it is really after, in order of how much each would tell us:

  * **the command list the hub's own shell prints.** If `devtools
    set-cmdline-switch` is gone or changed on newer firmware, that is the whole
    answer and it is one `help` away.
  * **whether the payload is actually stored.** A read-back of the switch. The
    failing run never managed this, so it never knew whether the payload was
    even in place.
  * **the object model.** 398 objects on the unit that fails against 507 on the
    one that works: the names that differ say what this firmware took away.
  * **whether anything ever connects back.** If a payload is still armed from an
    earlier run, an agent may turn up while this is watching, which settles the
    reachability question outright.
"""
import os
import platform
import re
import sys
import time

from . import cli, control, dapi, identify, log, state, syslog

# Read-only, and every one of them exists to answer a specific question.
CLI_PROBES = [
    ("help", "the whole command list - what this firmware still offers"),
    ("devtools", "the devtools subcommands, if that word still means anything"),
    ("devtools show-cmdline-switch", "whether a payload is stored right now"),
    ("system", "the system subcommands"),
    ("system poweruser", "how the power user key is spelled on this build"),
    ("show configuration Device.SerialNumber", "a known-good read, to prove the "
                                               "session is really answering"),
    ("show", "what can be read"),
    ("auth", "the authentication commands"),
    ("devtools ?", "the devtools subcommands, if this CLI takes ? for help"),
    ("system ?", "the system subcommands the same way"),
    ("show ?", "what this firmware will show"),
    ("pwm", "which menu the session is in"),
    # Last on purpose: it opens the cli-config submenu, and anything after it
    # would be answered by that menu instead. The loop steps back out, but
    # there is no reason to lean on that.
    ("cli-config", "the CLI's own configuration menu"),
]

# URLs the hub loads by itself. If one of these can be pointed at us, it tests
# whether the hub can reach this computer without needing the payload to run.
FETCH_URLS = ("Dvms.HubApp.Url", "Dvms.HubApp.OobUrl", "Phone.App.Url",
              "Phone.App.OobUrl", "Provisioning.Server.Address",
              "Provisioning.Server.Type", "Logging.Remote.Syslog.Address")

# Why a browser might have no pages at all. A hub with no screen, or asleep,
# has nothing to draw - and the payload only runs when it draws.
AWAKE = ("Device.Sleeping", "Device.Idle", "Displays.MonitorCount",
         "Displays.Monitor1.State", "Displays.Monitor1.Manufacturer",
         "Device.Status.HDMIInputDetected", "Device.App.Name",
         "Device.App.Status", "Device.App.Version", "Phone.App.Status",
         "Preferences.PowerSaving.IdleTimeout", "Device.SetupCompleted",
         "Device.Status.ProvisionSuccessful", "Dvms.ServiceName",
         "Device.WAEVersion", "Device.Status.SystemWarning",
         "Features.OperationMode", "Device.Status.ServiceCode",
         "Device.Status.ConfigurationErrors",
         # every version the unit will name without a shell, because two units
         # that look alike can be different builds and the Dolby OS version is
         # not published on all firmware
         "Device.BoardRevision", "Device.CECControllerVersion",
         "Device.AppVersion", "Phone.VppVersion",
         "Provisioning.SoftwareAppVersion", "Device.UserAgent")

# Ports found on these units, plus the ones a hub might answer on that nothing
# has looked for yet. A sweep of all 65535 would be better and takes minutes;
# this is the list that has ever mattered, and it costs two seconds.
EXTRA_PORTS = (21, 23, 53, 80, 111, 139, 443, 445, 554, 631, 8000, 8008, 8080,
               8443, 9222, 9223, 12345, 12346, 12347, 12348, 22333, 22334,
               5900, 5901, 6000, 6001, 3000, 4000, 1935, 1883, 5060, 5061,
               8554, 10000, 49152)

CDP_PORT = 9222
# One place that knows what a diagnosis is called, so .gitignore can be
# checked against it rather than against a copy of the string.
NAME = "dolby-liberace-diagnosis-%s.txt"

WATCH_DEFAULT = 60


class Report:
    """Collects lines for the file and the screen at the same time."""

    def __init__(self):
        self.lines = []

    def head(self, text):
        self.lines.append("")
        self.lines.append("=" * 72)
        self.lines.append(text)
        self.lines.append("=" * 72)
        log.step(text)

    def say(self, key, value=""):
        self.lines.append("%-26s %s" % (key, value) if value != "" else str(key))
        log.info("%-24s %s" % (key, value) if value != "" else str(key))

    def quiet(self, text):
        """Into the file, not onto the screen - for the bulky parts."""
        self.lines.append(text)

    def text(self):
        return "\n".join(self.lines) + "\n"


def _host_side(r, host):
    r.head("this computer")
    r.say("tool", __import__("liberace").__version__)
    r.say("python", sys.version.split()[0])
    r.say("platform", "%s %s (%s)" % (platform.system(), platform.release(),
                                      platform.machine()))
    r.say("frozen build", str(bool(getattr(sys, "frozen", False))))
    try:
        r.say("address the hub would use", control.local_ip(host))
    except OSError as e:
        r.say("address the hub would use", "could not work it out: %s" % e)


def _ports(r, host):
    """Everything listening that this tool has ever cared about, in parallel.

    The unit holds more than the four ports the sweep looks for, and one of
    them - gui's own app link server, which is how the browser is told what to
    draw - would be worth finding if it were ever bound to the network.
    """
    import threading

    r.head("what answers on the unit")
    ports = sorted(set(list(identify.HUB_PORTS) + [dapi.PORT_WSS, CDP_PORT]
                       + list(EXTRA_PORTS)))
    found = {}
    lock = threading.Lock()

    def probe(p):
        t0 = time.time()
        open_ = identify.tcp_open(host, p, 2.0)
        with lock:
            found[p] = (open_, time.time() - t0)

    threads = [threading.Thread(target=probe, args=(p,), daemon=True) for p in ports]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)
    opened = [p for p in ports if found.get(p, (False,))[0]]
    for p in opened:
        r.say("tcp/%d" % p, "open (%.2fs)" % found[p][1])
    r.say("closed", ", ".join(str(p) for p in ports if p not in opened) or "none")
    r.say("", "%d of %d probed ports answer" % (len(opened), len(ports)))
    return opened


def _identify(r, host):
    r.head("what the unit says it is")
    res = identify.identify(host)
    for k in ("host", "mac", "serial", "serial_id", "model", "software", "ports",
              "is_hub", "why", "subject", "uptime", "devtools"):
        if res.get(k) not in (None, "", []):
            r.say(k, res[k])
    return res


def _channel(r, host):
    r.head("the control channel (tcp/%d)" % dapi.PORT_WSS)
    if not dapi.reachable(host, timeout=4.0):
        r.say("reachable", "NO - core_services may still be starting")
        return None
    r.say("reachable", "yes")
    try:
        with dapi.Dapi(host, timeout=20.0) as d:
            objs = d.objects()
            r.say("objects published", len(objs))
            r.say("", "(507 on the firmware this tool was built against)")
            try:
                for k, v in sorted(d.info().items()):
                    r.say("  " + k, v)
            except Exception as e:
                r.say("info()", "failed: %s" % e)

            _every_parameter(r, objs)

            r.quiet("")
            r.quiet("--- methods, per object ---")
            for name in sorted(objs):
                ms = [m[0] for m in (objs[name].get("methods") or [])
                      if isinstance(m, list) and m]
                if ms:
                    r.quiet("  %s: %s" % (name, ", ".join(sorted(ms))))
            return sorted(objs)
    except Exception as e:
        r.say("reading it failed", "%s: %s" % (e.__class__.__name__, e))
        return None


def _every_parameter(r, objs):
    """Every setting and what it is set to, straight out of the object model.

    This costs nothing: the hub sends all of it on every connection, and the
    tool was printing the names and dropping the values. It is the difference
    between "here are the parameters this firmware has" and "here is how this
    unit is configured", which is the question somebody debugging it is
    actually asking.
    """
    rows = []
    for name in sorted(objs):
        props = {}
        for p in objs[name].get("properties") or []:
            if isinstance(p, list) and len(p) >= 4:
                props[p[1]] = p[3]
        real = props.get("name")
        if not real:
            continue          # an object, not a setting
        value = props.get("value")
        if props.get("secure"):
            value = "(secure, not shown)" if value else ""
        flags = []
        if props.get("provisioned"):
            flags.append("provisioned")
        if props.get("changeable") is False:
            flags.append("read-only")
        if props.get("rebootOnChange"):
            flags.append("needs a reboot")
        rows.append((real, value, flags))

    r.say("settings published", len(rows))
    r.quiet("")
    r.quiet("--- every setting and its value ---")
    for real, value, flags in rows:
        shown = "" if value is None else str(value)
        if len(shown) > 300:
            shown = shown[:300] + "... (%d chars)" % len(str(value))
        r.quiet("  %-52s %s%s" % (real, shown,
                                  ("   [%s]" % ", ".join(flags)) if flags else ""))

    provisioned = [n for n, _, f in rows if "provisioned" in f]
    if provisioned:
        r.say("set by a provisioning server", ", ".join(provisioned[:12]))


def _web(r, host):
    """What the unit's own web servers say, with nothing offered to them."""
    import re as _re
    import ssl as _ssl
    import urllib.request as _u

    r.head("the unit's web servers")
    r.say("", "read only - no credentials are sent")
    ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = _ssl.CERT_NONE
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except Exception:
        pass
    for url in ("http://%s/" % host, "https://%s/" % host,
                "https://%s:22333/" % host, "http://%s/cgi-bin/" % host):
        try:
            req = _u.Request(url, headers={"User-Agent": "dolby-liberace"})
            with _u.urlopen(req, timeout=8, context=ctx) as f:
                body = f.read(4000).decode("utf-8", "replace")
                server = f.headers.get("Server") or ""
                title = _re.search(r"<title[^>]*>([^<]{0,80})", body, _re.I)
                r.say(url, "%s %s%s" % (f.status, server,
                                        ("  title: " + title.group(1)) if title else ""))
        except Exception as e:
            msg = str(e)
            m = _re.search(r"(\d{3})", msg)
            r.say(url, ("HTTP %s" % m.group(1)) if "HTTP Error" in msg else msg[:90])


def _aps(r, host, seconds=6.0):
    """The APS bus, which answers anybody and starts talking first.

    A second unauthenticated channel beside the WebChannel: connect and it
    pushes configuration events. Framing is [4B rest length][4B type][4B
    payload length][JSON], big-endian.
    """
    import json as _json
    import socket as _s
    import struct as _st

    r.head("the APS bus (tcp/4000)")
    r.say("", "read only - this only listens, it asks for nothing")
    try:
        sock = _s.create_connection((host, 4000), timeout=5)
    except OSError as e:
        r.say("open", "no (%s)" % e.__class__.__name__)
        return
    r.say("open", "YES - it answers with no credentials at all")
    got = b""
    sock.settimeout(seconds)
    try:
        end = time.time() + seconds
        while time.time() < end and len(got) < 200000:
            try:
                chunk = sock.recv(65536)
            except Exception:
                break
            if not chunk:
                break
            got += chunk
    finally:
        sock.close()
    msgs, i = [], 0
    while i + 12 <= len(got):
        total, kind, n = _st.unpack(">III", got[i:i + 12])
        if n > len(got) - i - 12:
            break
        msgs.append(got[i + 12:i + 12 + n])
        i += 12 + n
    r.say("bytes in %ds" % int(seconds), len(got))
    r.say("messages", len(msgs))
    if got and not msgs:
        r.say("", "it sent bytes this tool could not frame, which is worth "
                  "seeing: %s" % got[:60].hex(" "))
    if not got:
        r.say("", "it accepted the connection and said nothing. On the unit "
                  "this was written against it pushes a configuration event "
                  "within a second or two, so a silent bus is a difference "
                  "worth knowing about.")
    for m in msgs[:12]:
        try:
            r.quiet("  " + _json.dumps(_json.loads(m.decode("utf-8", "replace")))[:400])
        except ValueError:
            r.quiet("  " + m.decode("utf-8", "replace")[:300])


def _cdp(r, host):
    """What the hub's browser says about itself on the debugging port.

    That port is only open because our own switch asked for it, so finding it
    open proves the command line was applied. The version then says whether
    `--renderer-cmd-prefix` - the part that is not working - is a flag this
    build still honours.
    """
    import json as _json
    import urllib.request as _u

    r.head("the hub's browser (tcp/%d)" % CDP_PORT)
    pages = [None]
    if not identify.tcp_open(host, CDP_PORT, 3.0):
        r.say("open", "no")
        r.say("", "closed means our command line never took effect, or no "
                  "payload is armed")
        return pages[0]
    r.say("open", "YES - so the command line we set was applied")
    for path in ("/json/version", "/json/list"):
        url = "http://%s:%d%s" % (host, CDP_PORT, path)
        try:
            with _u.urlopen(url, timeout=8) as f:
                body = f.read().decode("utf-8", "replace")
        except Exception as e:
            r.say(path, "failed: %s" % e)
            continue
        r.say(path, "%d bytes" % len(body))
        try:
            parsed = _json.loads(body)
        except ValueError:
            r.quiet(body[:4000])
            continue
        if path == "/json/list":
            pages[0] = len(parsed) if isinstance(parsed, list) else None
            r.say("pages open", len(parsed) if isinstance(parsed, list) else "?")
            if isinstance(parsed, list) and not parsed:
                r.say("", "NONE - so no renderer exists, and the payload has "
                          "nothing to attach to. This is the blocking problem.")
        if path == "/json/version":
            # The port being open proves wal-e read the switch file - it
            # looks for that switch name before it parses anything - and
            # nothing else. Read out of the binary: there is no whitelist,
            # every switch in the file is applied. So a firmware that keeps
            # the port and drops the prefix still looks identical from out
            # here, and the prefix is the whole payload.
            cmd = control.browser_command_line(host, CDP_PORT)
            if cmd:
                r.say("started with", cmd[:300])
                r.say("", "renderer prefix applied: %s"
                          % ("YES" if "renderer-cmd-prefix" in cmd else
                             "NO - that is why the payload never runs"))
            else:
                r.say("started with", "the browser would not say "
                                      "(no Browser.getBrowserCommandLine)")
        if path == "/json/list" and isinstance(parsed, list) and not parsed:
            ok, said = control.create_target(host, CDP_PORT)
            r.say("Target.createTarget", "worked" if ok else "refused")
            r.say("", str(said)[:120])
            if ok:
                r.say("", "so a page CAN be made this way, which is the route "
                          "that does not need the hub's own app at all")
        if path == "/json/version" and isinstance(parsed, dict):
            for k in sorted(parsed):
                r.say("  " + k, str(parsed[k])[:150])
        r.quiet("")
        r.quiet("--- %s ---" % path)
        r.quiet(_json.dumps(parsed, indent=2)[:8000])
    return pages[0]


def _awake(r, host):
    """Is there anything for the browser to draw?

    The payload runs when a renderer spawns, and a renderer spawns when the
    app draws. A unit with no monitor, or asleep, draws nothing - and that
    looks exactly like the payload being blocked, which it is not.
    """
    r.head("is the unit awake, with something to draw")
    r.say("", "this decides whether a renderer can exist at all")
    if not dapi.reachable(host, timeout=4.0):
        r.say("control channel", "not reachable")
        return
    seen = {}
    try:
        with dapi.Dapi(host, timeout=20.0) as d:
            for name in AWAKE:
                try:
                    real = d.real_name(name)
                    if real is None:
                        r.say(name, "not on this firmware")
                        continue
                    seen[name] = d.value(name)
                    r.say(real, seen[name])
                except Exception as e:
                    r.say(name, "could not read it (%s)" % str(e)[:50])
    except Exception as e:
        r.say("reading it failed", "%s: %s" % (e.__class__.__name__, e))
    return seen


def _fetch_urls(r, host):
    """The URLs this unit loads by itself, read but not changed."""
    r.head("URLs the hub fetches on its own")
    r.say("", "read only - nothing here is set")
    if not dapi.reachable(host, timeout=4.0):
        r.say("control channel", "not reachable, so these cannot be read")
        return
    try:
        with dapi.Dapi(host, timeout=20.0) as d:
            for name in FETCH_URLS:
                try:
                    r.say(name, d.value(name))
                except Exception as e:
                    r.say(name, "not on this firmware (%s)" % str(e)[:60])
    except Exception as e:
        r.say("reading them failed", "%s: %s" % (e.__class__.__name__, e))


def _shell(r, host, passwords):
    r.head("the unit's shell, read-only")
    r.say("", "one session, two quick tries: every attempt takes one of the hub's "
              "few slots, and a slow diagnosis is one nobody runs")
    try:
        # Two quick tries, not the unlock path's four with three-minute waits.
        # A diagnosis nobody will sit through is a diagnosis nobody runs: a
        # first attempt at this took twelve minutes and was still going.
        session, password = cli.login(host, passwords, attempts=2, backoff=(25,))
    except Exception as e:
        # not just CliError: an unreachable host raises TimeoutError straight
        # from the socket, and that used to escape and lose the whole report
        r.say("could not log in", "%s: %s" % (e.__class__.__name__, e))
        return
    r.say("logged in", "yes")
    try:
        with session as sess:
            for cmd, why in CLI_PROBES:
                r.quiet("")
                r.quiet("--- %s" % cmd)
                r.quiet("    (%s)" % why)
                try:
                    out = sess.raw(cmd)
                except cli.CliError as e:
                    out = "<the session stopped answering: %s>" % e
                    r.say(cmd, "session died here")
                    r.quiet(out)
                    break
                r.say(cmd, "%d bytes" % len(out or ""))
                # the hub sends CRLF; keeping the CR doubles every line in
                # the file and makes it tiring to read
                for line in (out or "<no output>").replace("\r", "").splitlines():
                    r.quiet("    " + line)
                # A probe that opens a submenu leaves the session inside it,
                # and every probe after it would be answered by the wrong
                # shell - which is exactly what happened on 2026-12-07.
                if sess.prompt != cli.PROMPT:
                    try:
                        sess.raw("exit", settle=2.0)
                        r.quiet("    (stepped back out of %s)" % sess.prompt)
                    except Exception as e:
                        log.debug("could not leave %r: %s" % (sess.prompt, e))
    except Exception as e:
        r.say("the session failed", "%s: %s" % (e.__class__.__name__, e))


def _verdict(r, pages, seen):
    """What the facts above add up to, in the words somebody can act on.

    Two units, one difference. The hub that works has its setup completed and
    an app that fails to load a Dolby domain that no longer exists - a page, a
    renderer, and the payload runs on it. The hub that never ran the payload
    has setup not completed and `Device.App.Status` NOT_APPLICABLE: no app at
    all, no browser, nothing for a renderer command prefix to attach to.
    core_services calls that state "No apps to load for OOB".
    """
    r.head("what this adds up to")
    setup = seen.get("Device.SetupCompleted")
    status = str(seen.get("Device.App.Status") or "")
    if pages is None:
        r.say("", "the browser's debugging port is not open, so there is nothing "
                  "to conclude about renderers yet. Run `unlock`, which is what "
                  "opens it.")
        return
    if pages:
        r.say("", "the browser has %d page(s), so a renderer exists and the "
                  "payload has something to attach to. If nothing came back, "
                  "the problem is downstream of that." % pages)
        return
    r.say("pages open", 0)
    if status == "FAIL_INTERNAL":
        r.say("", "setup is complete and the app is being started, but it fails "
                  "with FAIL_INTERNAL. A page the tool lends the unit never "
                  "satisfies the app watchdog, so gui restarts the browser every "
                  "few seconds - which is harmless, and is what the repeated "
                  "fetches of our page are.")
        r.say("", "if the payload still has not run, the question is whether a "
                  "renderer exists at all. The lent page reports that itself "
                  "now: watch an `unlock` run for \"JavaScript RAN in the hub's "
                  "browser\".")
        return
    if setup in (False, "false", "False", 0, "0") or status == "NOT_APPLICABLE":
        r.say("", "THIS IS THE CAUSE. Setup was never completed on this unit, so "
                  "it runs no app at all (App.Status %s). The out-of-box wizard "
                  "is drawn by the native UI, not by the browser, so CEF holds "
                  "no page and a renderer command prefix has nothing to "
                  "prefix." % (status or "unknown"))
        r.say("", "the cure is to tell it setup is done and point its app at a "
                  "page the tool serves. `unlock` does that by itself from "
                  "0.1.17 on - no flag, nothing to pass.")
        r.say("", "on the unit that works: SetupCompleted true, App.Status "
                  "FAIL_CONNECTION_REFUSED - the app cannot reach Dolby's dead "
                  "cloud, draws an error page, and that page's renderer is what "
                  "has run the payload every time.")
    else:
        r.say("", "no pages, but setup IS completed - so the app should be "
                  "running and is not. Its status is %r." % status)


def _watch(r, host, seconds):
    r.head("does anything come back from the unit")
    r.say("", "a payload left armed by an earlier run would show up here")
    with control.Control(host, servedir=state.data_root(),
                         uploaddir=state.data_root()) as ctl:
        r.say("listening on", "%s:%d" % (ctl.advertise, ctl.port))
        end = time.time() + seconds
        while time.time() < end and not ctl.agent_fetches and not ctl.hello_at:
            time.sleep(1.0)
        r.say("fetched the agent", ctl.agent_fetches)
        r.say("an agent checked in", "yes" if ctl.hello_at else "no")
        if not ctl.agent_fetches:
            for line in ctl.nothing_back():
                r.quiet(line)


# What a healthy unit says all day, measured on one: there is no point
# pointing any of it out.
HARMLESS = (
    "Unsupported id for remote-debugging-port",   # the children all log it
    "has no notify signal and is not constant",
    "CERT_PKIXVerifyCert for localhost failed",
    "does not have a valid SSL certificate",
    "Lost connection to database",
    "audio_context.cc",
    "ReferenceError: ui is not defined",
    "Unknown request (getJBLatency)",
    "No WebRTC media anymore",
    "AudioProxyClient shutted down",
    "PeerConnection created",
    "PeerConnection closed",
)

# What is worth saying out loud, and what it means.
TELLING = (
    ("Cannot start http server for devtools",
     "the browser came up with NO debugging port - the one going down still "
     "held it. Everything this tool does through tcp/9222 is then talking to "
     "a dying process."),
    ("Address already in use",
     "a port collision while restarting, which is what costs the browser its "
     "debugging port."),
    ("failed to update the watchdog",
     "the app did not answer gui in time, so the browser is being restarted "
     "on a loop."),
    ("Failed to load URL",
     "the app's page would not load. Expected on any unit still pointed at "
     "Dolby's cloud, which no longer exists."),
    ("createBrowser",
     "the browser was actually created - so a renderer exists, which is what "
     "the payload needs."),
    ("X e-event",
     "an X error. One or two while windows are torn down is ordinary; a "
     "stream of them means the display side is broken, and a unit whose X is "
     "broken can never draw a page."),
    ("start failed to bind TCP server",
     "another port collision on restart, same cause as the devtools one."),
    ("Failed to start wal-e",
     "the browser process would not start at all."),
    ("No apps to load",
     "the unit has no app to run, which is the out-of-box state."),
    ("klogd started",
     "the busybox build date in this line dates the whole userland, which is "
     "the one thing a unit will tell you about its age without a shell. The "
     "firmware this tool was built against says BusyBox v1.24.1 "
     "(2020-01-22)."),
)


def _summarise(r, lines):
    """What stands out in the unit's log, so nobody has to read all of it.

    A quiet minute on a healthy unit is 484 lines and a full unlock is 1463;
    about six of them ever matter, and which six is now known.
    """
    import collections

    by_part = collections.Counter()
    for at, peer, text in lines:
        m = re.search(r"videohub\[\d+\]: ([A-Za-z]+) ", text)
        by_part[m.group(1) if m else "other"] += 1
    r.say("", "by part: %s" % ", ".join("%s %d" % (k, v)
                                        for k, v in by_part.most_common(8)))

    for needle, meaning in TELLING:
        hits = [t for _, _, t in lines if needle in t]
        if not hits:
            continue
        r.say(needle, "%d time(s)" % len(hits))
        r.say("", meaning)
        r.say("", hits[0][:220])

    # The absence of this one is the loudest thing a capture can say.
    if not any("createBrowser" in t for _, _, t in lines):
        r.say("createBrowser", "NEVER")
        r.say("", "the browser was never created while this was running, so "
                  "there is no page, no renderer, and nothing for the payload "
                  "to attach to. That is the blocking problem on this unit, "
                  "and it is upstream of anything this tool does.")

    status = []
    for _, _, text in lines:
        m = re.search(r"Device App status: ([A-Z_]+)", text)
        if m and (not status or status[-1] != m.group(1)):
            status.append(m.group(1))
    if status:
        r.say("app status went", " -> ".join(status[:12]))

    noise = sum(1 for _, _, t in lines if any(h in t for h in HARMLESS))
    if noise:
        r.say("", "%d lines are things a healthy unit says all day and are not "
                  "worth reading" % noise)


def _scrub(text, secrets):
    """Nothing the operator holds goes into a file meant to be sent on.

    The unit does not log its own CLI password or power user key - checked
    against a real one - and it masks its proxy password itself. This is so
    that stays true whatever a firmware decides to print.
    """
    for secret in secrets:
        if secret and len(str(secret)) >= 4:
            text = text.replace(str(secret), "****")
    return text


def _hub_log(r, capture, secrets=()):
    """Everything the unit said about itself while this was running."""
    r.head("the unit's own log, while this was running")
    lines = capture.lines if capture else []
    if capture is None:
        r.say("", "not asked for. Add --syslog and the unit streams its own log "
                  "into this file, which is the fastest way to find out why one "
                  "misbehaves.")
        return
    if not lines:
        r.say("", "asked for, but the unit sent nothing. Either UDP is blocked "
                  "inbound on this machine or this firmware ignores the setting.")
        return
    r.say("lines", len(lines))
    try:
        _summarise(r, lines)
    except Exception as e:
        r.say("could not summarise it", "%s: %s" % (e.__class__.__name__, e))
    r.quiet("")
    for at, peer, text in lines:
        r.quiet("%7.1fs %s" % (at, _scrub(text, secrets)))


def run(host, passwords, watch=WATCH_DEFAULT, dest=None, hub_log=False):
    """Collect the lot and write it where it can be found."""
    r = Report()
    r.lines.append("dolby-liberace diagnosis, %s"
                   % time.strftime("%Y-%m-%d %H:%M:%S"))
    r.lines.append("Nothing here writes to the unit.")

    def step(fn, *a):
        """One section failing must not cost the rest of the report."""
        try:
            return fn(r, *a)
        except Exception as e:
            r.say("this section failed", "%s: %s" % (e.__class__.__name__, e))
            log.warn("that section failed (%s); carrying on with the rest" % e)
            return None

    capture = None
    if hub_log:
        # started first and closed last, so it spans everything below
        capture = syslog.Capture(host, on_line=lambda t: None, loud=True)
        capture.__enter__()
        syslog.kick_app(host)
    try:
        step(_host_side, host)
        step(_ports, host)
        step(_identify, host)
        step(_channel, host)
        step(_web, host)
        step(_aps, host)
        pages = step(_cdp, host)
        seen = step(_awake, host) or {}
        step(_verdict, pages, seen)
        step(_fetch_urls, host)
        step(_shell, host, passwords)
        if watch:
            step(_watch, host, watch)
        if capture is not None:
            capture.listener and time.sleep(2.0)
        step(_hub_log, capture, passwords)
    finally:
        if capture is not None:
            capture.__exit__(None, None, None)
        dest = dest or os.path.join(
            state.program_dir() if state._writable(state.program_dir())
            else state.data_root(),
            NAME % time.strftime("%Y%m%d-%H%M%S"))
        with open(dest, "w", encoding="utf-8", newline="\n") as f:
            f.write(r.text())
        log.ok("written to %s" % dest)
        log.info("send that file - it has no password in it that the unit does "
                 "not already tell anyone who asks")
    return dest
