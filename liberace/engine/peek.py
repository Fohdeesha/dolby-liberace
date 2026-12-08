"""Read a unit's own files through its browser, with no shell and no root.

For a unit the payload cannot run on. Guessing at why its child processes die,
one guess per round trip with somebody else's hub on the other end, is not a
way to work; this reads the answer off the unit instead.

It rests on one measured fact: `--remote-debugging-port=9222` is the only
switch set that no firmware we have met objects to. With just that, the
browser keeps a live renderer and answers the DevTools protocol. A tab pointed
at a `file://` URL renders the file, and the protocol reads back what it
rendered. The browser runs as root, so that is every file on the unit.

Directories render as a listing, which is how to find a file whose path we are
not sure of - and the first thing worth checking on a unit where every child
process dies is whether the path in `--browser-subprocess-path` exists at all.

Nothing here writes to the unit except the browser's switches, which are put
back, and the three app settings, which are put back with them.
"""
import json
import re
import time
import urllib.request

from . import cli, control, dapi, identify, log

PORT = 9222

# What to read on a unit that cannot run the payload, in the order that
# answers the question fastest.
DEFAULT = (
    # First, because it names the switch file's path outright and so answers
    # in one read what a search of the filesystem takes minutes to. Note it
    # only tests the file for existence - to decide whether X starts with a
    # cursor - and the Qt launcher reads the contents; the path is what is
    # wanted here either way.
    "/etc/init.d/vh-gui",
    # The script that actually starts the browser, and the one most likely to
    # differ between firmware generations.
    "/usr/bin/vh-x-session",
    control.FLAG_PATH.rsplit("/", 1)[0] + "/",   # does the switch file exist?
    control.FLAG_PATH,                           # and does it hold what we sent?
    "/usr/dolby/data/",
    # Which of the payload's downloads this unit could even run. The chain
    # names programs; a listing says whether they are there.
    "/bin/",
    "/usr/bin/",
    # What the payload's own shell last said, if it ran at all.
    control.ERR_PATH,
)
# Not /proc: its files are zero length and this browser renders nothing for
# them. Measured on K0008009 - /proc/version, /proc/self/cmdline and
# /proc/self/environ all came back empty through a browser that renders
# /bin/ perfectly.

# What the payload's download chain needs one of, and the other ways out.
DOWNLOADERS = ("busybox", "wget", "curl", "python3", "nc", "tftp", "ftpget")


def programs_in_listing(text):
    """The names in a rendered directory listing.

    The browser renders a directory as `Index of /bin/`, a parent link, a
    header row, then one tab-separated row per entry.
    """
    out = set()
    for line in (text or "").splitlines():
        name = line.split("\t", 1)[0].strip()
        if not name or name.startswith(("Index of", "[parent", "Name")):
            continue
        out.add(name.rstrip("/"))
    return out


def downloaders_present(read):
    """Which of the payload's downloads a unit has, out of the listings read."""
    have = {}
    for d in ("/bin/", "/usr/bin/"):
        for name in programs_in_listing(read.get(d)):
            if name in DOWNLOADERS:
                have.setdefault(name, []).append(d + name)
    return have

# How the launcher's init script names the switch file. Any path it tests for
# readability or reads is a candidate; on WAE 72 the line is
#     if [ -r "/usr/dolby/data/poweruser/flag_devtools" ]; then
SWITCH_IN_SCRIPT = re.compile(
    r"['\"\s=]((?:/[\w.+-]+)+)" , re.I)


def targets(host, port=PORT, timeout=8.0):
    with urllib.request.urlopen("http://%s:%d/json/list" % (host, port),
                                timeout=timeout) as f:
        return json.loads(f.read().decode("utf-8", "replace"))


class Cdp:
    """Just enough of the DevTools protocol to navigate and read a page."""

    def __init__(self, ws_url, timeout=15.0):
        rest = ws_url.split("://", 1)[1]
        hostport, _, path = rest.partition("/")
        host, _, port = hostport.partition(":")
        self.ws = dapi._Socket(host, int(port or 80), False, timeout,
                               path="/" + path)
        self.id = 0

    def send(self, method, **params):
        self.id += 1
        self.ws.send(json.dumps({"id": self.id, "method": method,
                                 "params": params}))
        for _ in range(400):
            try:
                msg = json.loads(self.ws.recv())
            except Exception:
                return None
            if msg.get("id") == self.id:
                return msg
        return None

    def read(self, path, settle=1.2):
        self.send("Page.enable")
        self.send("Page.navigate", url="file://" + path)
        time.sleep(settle)
        r = self.send("Runtime.evaluate",
                      expression="document.body ? document.body.innerText : ''",
                      returnByValue=True)
        if not r:
            return None
        return ((r.get("result") or {}).get("result") or {}).get("value")

    def close(self):
        try:
            self.ws.close()
        except Exception:
            pass



def read_now(host, paths, port=PORT, timeout=10.0):
    """Read files through a browser that already has the debugging port open.

    Changes nothing on the unit: no switches, no settings, no shell, nothing
    executed. That is what makes it usable in the middle of a failed run, where
    the payload is still armed and the unit's own /tmp is the only witness to
    what happened.

    Returns {path: text} for whatever could be read; a path that could not be
    read is simply absent.
    """
    pages = []
    for attempt in (0, 1):
        try:
            ts = targets(host, port=port, timeout=timeout)
        except Exception as e:
            log.debug("nothing on tcp/%d: %s" % (port, e))
            return {}
        pages = [t for t in ts if t.get("webSocketDebuggerUrl")]
        if pages or attempt:
            break
        # A browser with nothing open has no renderer to read a file with. One
        # unit was found running its browser with an empty /json/list, so ask
        # for a tab rather than giving up on a port that answers.
        control.spawn_renderer(host, cdp_port=port)
    if not pages:
        log.debug("tcp/%d answers but the browser has no page to read with" % port)
        return {}
    out = {}
    cdp = Cdp(pages[0]["webSocketDebuggerUrl"])
    try:
        for p in paths:
            try:
                out[p] = cdp.read(p)
            except Exception as e:
                log.debug("reading %s: %s" % (p, e))
    finally:
        cdp.close()
    return out


def switch_file_from_script(text):
    """The switch file's path, out of the launcher's own init script.

    The launcher tests the file for readability before putting it on the
    browser's command line, so the script names the path. That is the whole
    question on a unit whose child processes die: this tool writes the file
    where WAE 72 keeps it, and a firmware that keeps it elsewhere is being
    told to run a file that is not there.

    Every absolute path in the script is a candidate; the one wanted is the
    one whose last part says what it is.
    """
    wanted = ("flag", "devtools", "cmdline", "switch")
    for m in SWITCH_IN_SCRIPT.finditer(text or ""):
        path = m.group(1)
        last = path.rsplit("/", 1)[-1].lower()
        if any(w in last for w in wanted):
            return path
    return None

def _only_debug_port(host, passwords):
    session, _pw = cli.login(host, passwords)
    try:
        session.run("devtools set-cmdline-switch %s"
                    % cli.quote_arg(control.plain_switches(PORT)),
                    total=30, require=False)
        return True
    finally:
        try:
            session.close()
        except Exception:
            pass


# The hub refuses a URL that is not well formed, and `about:blank` is not. Its
# own login page is served on every unit of both firmware generations, needs
# nothing of ours running, and gives the browser a real page - which is all
# this needs, because a page means a renderer and a renderer means a target to
# drive.
# Tried in order. The hub refuses a URL it does not consider well formed, and
# which it accepts differs between firmware, so this does not rest on one.
DRAW_URLS = ("about:blank", "http://127.0.0.1/", "http://127.0.0.1:8080/")


def _draw(host, urls=DRAW_URLS):
    was = {}
    try:
        chan = dapi.Session(host, timeout=25.0)
    except Exception as e:
        log.debug("no control channel to point the app with: %s" % e)
        return was
    try:
        for name in ("Device.SetupCompleted", "Dvms.HubApp.Url",
                     "Dvms.HubApp.OobUrl"):
            try:
                was[name] = chan.value(name)
            except Exception:
                pass
        try:
            chan.set_value("Device.SetupCompleted", True)
        except Exception as e:
            log.debug("Device.SetupCompleted: %s" % e)
        for url in urls:
            kept = False
            for name in ("Dvms.HubApp.Url", "Dvms.HubApp.OobUrl"):
                try:
                    chan.set_value(name, url)
                    kept = True
                except Exception as e:
                    log.debug("%s = %r: %s" % (name, url, e))
            if kept:
                log.info("pointed its app at %s" % url)
                break
        try:
            chan.call("appManager", "restartWale")
        except Exception as e:
            log.debug("appManager.restartWale: %s" % e)
    finally:
        chan.close()
    return was


def _put_back(host, passwords, was):
    # Clear them outright rather than leave the debugging port open: this runs
    # on somebody else's unit and should leave nothing of ours behind.
    try:
        session, _pw = cli.login(host, passwords)
        try:
            session.run("devtools set-cmdline-switch %s" % cli.quote_arg(""),
                        total=20, require=False)
            log.info("the browser's switches are cleared")
        finally:
            try:
                session.close()
            except Exception:
                pass
    except Exception as e:
        log.debug("could not clear the switches: %s" % e)
    if not was:
        return
    try:
        chan = dapi.Session(host, timeout=25.0)
        try:
            for name, value in was.items():
                chan.set_value(name, "" if value is None else value)
        finally:
            chan.close()
    except Exception as e:
        log.debug("could not put the app settings back: %s" % e)


def run(host, passwords, paths=None, cmdline=True, find=True):
    """Read what a unit says about itself. Returns {path: text}."""
    paths = list(paths or DEFAULT)
    log.step("reading this unit's own files through its browser")
    log.info("this needs no root and runs nothing on the unit; it sets the "
             "browser's switches to the debugging port alone and puts them back")
    if not _only_debug_port(host, passwords):
        log.fail("could not set the browser's switches")
        return None
    was = _draw(host)
    pages = []
    try:
        # The port opening and a page existing are two different waits, and
        # saying which one never happened is the difference between "the
        # switch did not take" and "the browser has nothing open".
        opened = False
        for n in range(60):
            time.sleep(5)
            if not opened:
                opened = identify.tcp_open(host, PORT, 2.0)
                if opened:
                    log.ok("its debugging port is open after %ds" % ((n + 1) * 5))
            if not opened:
                continue
            try:
                ts = targets(host)
            except Exception:
                ts = []
            pages = [t for t in ts if t.get("webSocketDebuggerUrl")]
            if pages:
                log.ok("the browser has %d targets to read files with" % len(ts))
                break
            if n % 6 == 5:
                # no page of its own, so ask for one
                try:
                    urllib.request.urlopen(
                        "http://%s:%d/json/new?about:blank" % (host, PORT),
                        timeout=8).read()
                    log.debug("asked the browser to open a tab")
                except Exception as e:
                    log.debug("/json/new: %s" % e)
        if not pages:
            if opened:
                log.fail("its debugging port is open but the browser has no "
                         "page, so there is no renderer to read files with")
            else:
                log.fail("the browser never opened tcp/%d, so the switches "
                         "this set were not applied" % PORT)
            return None
        got = {}
        cdp = Cdp(pages[0]["webSocketDebuggerUrl"])
        try:
            for p in paths:
                try:
                    text = cdp.read(p)
                except Exception as e:
                    log.warn("could not read %s: %s" % (p, e))
                    continue
                got[p] = text
                log.step(p)
                lines = (text or "(nothing)").splitlines()
                # Scripts are the point of this; a listing rarely is.
                cap = 200 if p.endswith(("-session", "vh-gui", ".sh")) else 40
                for line in lines[:cap]:
                    log.info("    %s" % line[:200])
                if len(lines) > cap:
                    log.info("    ... %d more lines" % (len(lines) - cap))
            named = switch_file_from_script(got.get("/etc/init.d/vh-gui") or "")
            if named:
                got["switch_file"] = named
                log.ok("this unit's switch file is %s" % named)
                if named != control.FLAG_PATH:
                    log.warn("that is NOT where this tool puts it (%s), which is "
                             "why nothing it writes there is ever read"
                             % control.FLAG_PATH)
                    log.info("run the unlock again with --flag-path %s" % named)
                else:
                    log.info("which is where this tool puts it, so the switch "
                             "file is not the problem on this unit")
            elif find:
                try:
                    got["switch_file"] = find_switch_file(host, passwords, cdp=cdp)
                except Exception as e:
                    log.warn("the search for the switch file stopped: %s" % e)
            say_downloaders(got)
            if cmdline:
                log.step("what its browser was started with")
                argv, why = control.browser_argv(host, PORT)
                if argv:
                    got["cmdline"] = " ".join(argv)
                    log.info("%d arguments:" % len(argv))
                    for a in argv:
                        log.info("    %s" % a[:200])
                else:
                    log.warn("the browser would not say: %s" % why)
        finally:
            try:
                cdp.close()
            except Exception:
                pass
        return got
    finally:
        _put_back(host, passwords, was)

def say_findings(got):
    """Say what a read of a unit's own files means. Returns its switch file.

    The two questions that follow a run where nothing came back, both of them
    answers rather than inferences: a firmware that keeps its switch file
    somewhere else is being told to run a file that is not there, and a unit
    with none of the chain's programs cannot download whatever else is right.
    """
    if not got:
        return None
    named = switch_file_from_script(got.get("/etc/init.d/vh-gui") or "")
    if named:
        if named == control.FLAG_PATH:
            log.ok("its own launcher names the switch file %s, which is where "
                   "this tool writes it" % named)
        else:
            log.warn("its own launcher names the switch file %s, NOT the %s "
                     "this tool writes - so nothing stored there was ever read"
                     % (named, control.FLAG_PATH))
            log.info("run it again with --flag-path %s" % named)
    held = got.get(control.FLAG_PATH)
    if held is not None:
        held = held.strip()
        log.info("%s holds %d characters%s"
                 % (control.FLAG_PATH, len(held),
                    "" if held else " - it is empty"))
    say_downloaders(got)
    return named


def say_downloaders(got):
    """Say which of the payload's downloads this unit could run."""
    if not any(got.get(d) for d in ("/bin/", "/usr/bin/")):
        return
    have = downloaders_present(got)
    log.step("what this unit could download with")
    for name in DOWNLOADERS:
        where = have.get(name)
        log.info("    %-8s %s" % (name, ", ".join(where) if where else "not there"))
    if "busybox" not in have and "wget" not in have:
        log.warn("neither busybox nor wget is on this unit, so the payload's "
                 "chain has nothing to download with. `--fetch devtcp` needs "
                 "no program at all and is the one to use here")
    elif "busybox" in have and "/bin/busybox" not in have["busybox"]:
        log.info("busybox is not in /bin on this unit, which the chain also "
                 "tries by absolute path")


# Where a switch file might live. The first is where WAE 72 keeps it; the rest
# are the places a build that moved it would plausibly have put it.
CANDIDATE_DIRS = (
    "/usr/dolby/data/poweruser/",
    "/usr/dolby/data/",
    "/usr/dolby/sdata/",
    "/usr/dolby/data/etc/",
    "/tmp/",
    "/var/volatile/tmp/",
)


def find_switch_file(host, passwords, cdp=None):
    """Where this unit stores `devtools set-cmdline-switch`. None if not found.

    Stores a marker only it would contain, then looks for a file containing it.
    A directory listing renders as text in the browser, so this walks the
    likely directories rather than guessing one path and believing it.
    """
    import uuid
    mark = "dvhfind%s" % uuid.uuid4().hex[:10]
    log.step("finding where this unit keeps its switch file")
    try:
        session, _pw = cli.login(host, passwords)
        try:
            session.run("devtools set-cmdline-switch %s"
                        % cli.quote_arg("%s --%s" % (control.plain_switches(PORT), mark)),
                        total=30, require=False)
        finally:
            try:
                session.close()
            except Exception:
                pass
    except Exception as e:
        log.warn("could not store a marker through the CLI: %s" % e)
        return None

    close_after = cdp is None
    if cdp is None:
        try:
            pages = [t for t in targets(host) if t.get("webSocketDebuggerUrl")]
        except Exception as e:
            log.warn("the browser is not answering on tcp/%d: %s" % (PORT, e))
            return None
        if not pages:
            log.warn("the browser has no page to read files with")
            return None
        cdp = Cdp(pages[0]["webSocketDebuggerUrl"])
    try:
        for d in CANDIDATE_DIRS:
            listing = cdp.read(d, settle=0.9) or ""
            if not listing.strip():
                continue
            names = [n.strip() for n in listing.splitlines() if n.strip()]
            log.debug("%s holds %d entries" % (d, len(names)))
            for n in names:
                n = n.split()[0].rstrip("/")
                if not n or n in (".", ".."):
                    continue
                if "flag" not in n.lower() and "switch" not in n.lower() \
                        and "cmdline" not in n.lower():
                    continue
                path = d + n
                body = cdp.read(path, settle=0.7) or ""
                if mark in body:
                    log.ok("this unit keeps its switch file at %s" % path)
                    return path
                log.debug("%s does not hold the marker" % path)
        log.warn("no file under %d likely directories held the marker"
                 % len(CANDIDATE_DIRS))
        log.info("the switch file is somewhere else, or the CLI stores it "
                 "without writing a file at all")
        return None
    finally:
        if close_after:
            cdp.close()
