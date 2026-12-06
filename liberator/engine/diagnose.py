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
import sys
import time

from . import cli, control, dapi, identify, log, state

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
    ("cli-config", "the CLI's own configuration menu"),
]

# URLs the hub loads by itself. If one of these can be pointed at us, it tests
# whether the hub can reach this computer without needing the payload to run.
FETCH_URLS = ("Dvms.Hub.App.Url", "Dvms.Hub.App.OobUrl", "Phone.App.Url",
              "Phone.App.OobUrl", "Provisioning.Server.Address",
              "Logging.Remote.Syslog.Address")

# Why a browser might have no pages at all. A hub with no screen, or asleep,
# has nothing to draw - and the payload only runs when it draws.
AWAKE = ("Device.Sleeping", "Device.Idle", "Displays.MonitorCount",
         "Displays.Monitor1.State", "Displays.Monitor1.Manufacturer",
         "Device.Status.HDMIInputDetected", "Device.App.Name",
         "Device.App.Status", "Device.App.Version", "Phone.App.Status",
         "Preferences.PowerSaving.IdleTimeout", "Device.SetupCompleted",
         "Device.Status.ProvisionSuccessful", "Dvms.ServiceName",
         "Device.WAEVersion", "Device.Status.SystemWarning")

CDP_PORT = 9222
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
    r.say("tool", __import__("liberator").__version__)
    r.say("python", sys.version.split()[0])
    r.say("platform", "%s %s (%s)" % (platform.system(), platform.release(),
                                      platform.machine()))
    r.say("frozen build", str(bool(getattr(sys, "frozen", False))))
    try:
        r.say("address the hub would use", control.local_ip(host))
    except OSError as e:
        r.say("address the hub would use", "could not work it out: %s" % e)


def _ports(r, host):
    r.head("what answers on the unit")
    for port in list(identify.HUB_PORTS) + [dapi.PORT_WSS, 9222]:
        t0 = time.time()
        open_ = identify.tcp_open(host, port, 2.0)
        r.say("tcp/%d" % port, "%s (%.2fs)" % ("open" if open_ else "closed",
                                               time.time() - t0))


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

            r.quiet("")
            r.quiet("--- every object name ---")
            for name in sorted(objs):
                r.quiet("  " + name)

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
    if not identify.tcp_open(host, CDP_PORT, 3.0):
        r.say("open", "no")
        r.say("", "closed means our command line never took effect, or no "
                  "payload is armed")
        return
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
            r.say("pages open", len(parsed) if isinstance(parsed, list) else "?")
            if isinstance(parsed, list) and not parsed:
                r.say("", "NONE - so no renderer exists, and the payload has "
                          "nothing to attach to. This is the blocking problem.")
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
    try:
        with dapi.Dapi(host, timeout=20.0) as d:
            for name in AWAKE:
                try:
                    r.say(name, d.value(name))
                except Exception as e:
                    r.say(name, "not on this firmware (%s)" % str(e)[:50])
    except Exception as e:
        r.say("reading it failed", "%s: %s" % (e.__class__.__name__, e))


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
    except Exception as e:
        r.say("the session failed", "%s: %s" % (e.__class__.__name__, e))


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


def run(host, passwords, watch=WATCH_DEFAULT, dest=None):
    """Collect the lot and write it where it can be found."""
    r = Report()
    r.lines.append("dolby-liberator diagnosis, %s"
                   % time.strftime("%Y-%m-%d %H:%M:%S"))
    r.lines.append("Nothing here writes to the unit.")

    def step(fn, *a):
        """One section failing must not cost the rest of the report."""
        try:
            fn(r, *a)
        except Exception as e:
            r.say("this section failed", "%s: %s" % (e.__class__.__name__, e))
            log.warn("that section failed (%s); carrying on with the rest" % e)

    try:
        step(_host_side, host)
        step(_ports, host)
        step(_identify, host)
        step(_channel, host)
        step(_cdp, host)
        step(_awake, host)
        step(_fetch_urls, host)
        step(_shell, host, passwords)
        if watch:
            step(_watch, host, watch)
    finally:
        dest = dest or os.path.join(
            state.program_dir() if state._writable(state.program_dir())
            else state.data_root(),
            "dolby-liberator-diagnosis-%s.txt" % time.strftime("%Y%m%d-%H%M%S"))
        with open(dest, "w", encoding="utf-8", newline="\n") as f:
            f.write(r.text())
        log.ok("written to %s" % dest)
        log.info("send that file - it has no password in it that the unit does "
                 "not already tell anyone who asks")
    return dest
