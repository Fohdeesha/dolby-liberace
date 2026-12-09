"""Find out which way into a unit's browser works, on firmware we have not met.

The unlock gets root by making the hub's browser run a shell. CEF is told to
launch a subprocess through `/bin/sh`, and the file it is told to launch is the
switch file, so the shell reads the switch file as a script. That works on
WAE 72. On WAE 67 it does not, and the unit's own log says why:

    ERROR:service_manager_context.cc(258)]
        Attempting to run unsupported native service: /usr/bin/content_renderer.service
    ERROR:browser_gpu_channel_host_factory.cc(119)] Failed to launch GPU process.

followed by `Failed to load URL ... ERR_ABORTED`, `App status: FAIL_INTERNAL`
and `Rendering Process has terminated` - over and over, because the launcher
keeps recovering and retrying. Measured on K0005169: 54 of the first, 53 of the
last, and no renderer ever.

That is a different Chromium with a different way of starting subprocesses, and
guessing which switch it dislikes, one guess per round trip with somebody
else's unit on the other end, is not a way to work. So this tries each way in
turn and reports what the unit did with each:

  * **plain** - nothing but the debugging port. The baseline: if even this
    draws nothing, the unit's trouble is upstream of anything this tool does.
  * **subpath** - the debugging port and `--browser-subprocess-path`, with no
    launcher prefix at all. Nothing can execute through this one, so if it
    breaks rendering, the subprocess path is the switch at fault and not the
    prefix - which is the assumption this would otherwise rest on.
  * **renderer** - what the unlock uses today.
  * **gpu** - the GPU process instead. A browser with no page still starts one,
    which is why the payload sets it as well.
  * **zygote** - the zygote. On Linux it is launched directly rather than
    through the service manager, so it is the most likely of these to survive
    on a build whose service manager cannot run native services.

Each round is: set the switches, restart the browser, lend it a page, and watch
three things that cannot be confused with one another -

    the page was fetched    the browser asked this computer for the page
    the page was rendered   the page's own markers came back, so a renderer ran
    the script was fetched  the switch file executed - the way in

Nothing here writes to the flash. It changes the switch file and three settings
and puts all of them back, whatever happens.
"""
import os
import shutil
import tempfile
import time

from . import (cli, control, dapi, discover, identify, job, log, peek, state,
               syslog)

PORT = 9222

# What the report is called when nobody says where to put it. Beside the
# program, like a diagnosis: this command exists to produce a file to send on,
# and it used to produce one only when asked.
NAME = "dolby-liberace-probe-%s.txt"

# Every way of asking CEF to launch a subprocess through a shell that is worth
# trying, with what each one tells us. Ordered so the harmless ones go first.
WAYS = (
    ("plain", (),
     "nothing but the debugging port, to see what this unit does unaided. "
     "Every other round means nothing unless this one renders"),
    ("renderer", ("--renderer-cmd-prefix=/bin/sh", "--browser-subprocess-path=%(flag)s"),
     "what the unlock uses today"),
    ("subpath", ("--browser-subprocess-path=%(flag)s",),
     "the subprocess path on its own. Every child is then exec'd from the "
     "switch file, which has no execute bit, so this breaks rendering on "
     "EVERY firmware - including the one the unlock works on. It is here for "
     "the opposite reading: a unit that still renders with this set is one "
     "whose browser ignored the switch, and no shape that needs it can ever "
     "work there"),
    ("gpu", ("--gpu-launcher=/bin/sh", "--browser-subprocess-path=%(flag)s"),
     "the GPU process, which exists even when nothing is drawn"),
    ("zygote", ("--zygote-cmd-prefix=/bin/sh", "--browser-subprocess-path=%(flag)s"),
     "the zygote, launched directly rather than through the service manager"),
    ("envprefix", ("--renderer-cmd-prefix=/usr/bin/env",),
     "a renderer prefix that cannot break anything: `env <browser> "
     "--type=renderer` is a working renderer. If this renders, the prefix "
     "switch is applied and harmless and the subprocess path is what kills "
     "this unit; if it does not, any prefix is fatal here"),
    ("envmark", ("--renderer-cmd-prefix='/usr/bin/env MARK=1'",),
     "the same prefix with two words in it. If this renders, this firmware "
     "takes the quotes off and a two-word prefix survives - which is what "
     "every way in that avoids the subprocess path needs. If it does not "
     "while envprefix does, the quotes are kept and no quoted way in can work "
     "here"),
    ("wrapped", ("--renderer-cmd-prefix='/bin/sh %(flag)s'",),
     "a prefix of two words and no subprocess path at all, so the zygote and "
     "the GPU process go on exec'ing a real binary. Measured on WAE 72: the "
     "hub splits its switch file the way a shell would, so the quotes hold "
     "the two words together and are taken off. A firmware that does not take "
     "them off gets `'/bin/sh` as the program to run, and every child dies"),
    ("wrapzygote", ("--zygote-cmd-prefix='/bin/sh %(flag)s'",),
     "the same two-word prefix on the zygote, which Linux launches directly "
     "rather than through the service manager that the older firmware cannot "
     "run"),
    ("wrapgpu", ("--gpu-launcher='/bin/sh %(flag)s'",),
     "the same on the GPU process, which exists even when nothing is drawn"),
    ("wraputility", ("--utility-cmd-prefix='/bin/sh %(flag)s'",),
     "the same on a utility process"),
    ("ppapi", ("--register-pepper-plugins=/x;application/x-dvh",
               "--ppapi-plugin-launcher='/bin/sh %(flag)s'"),
     "a pepper plugin process, which this Chromium starts the old way rather "
     "than through the service manager"),
    ("shellout", (),
     "a shell command and no launcher switch at all, to see whether the "
     "launcher starts the browser through a shell rather than exec'ing it"),)


# Ways whose switch list cannot execute anything by itself, but that carry the
# script anyway because what is being tested is whether something else runs it.
ALWAYS_SCRIPT = ("shellout",)

# Ways that are there to be watched rather than to execute: their prefix runs
# the browser and nothing of ours, so a script in the switch file would only
# add tokens to the thing being measured.
NEVER_SCRIPT = ("envprefix", "envmark")

# `wrapped` hands the flag file to the shell through the prefix instead of
# through --browser-subprocess-path, so the browser binary arrives as $1 and
# the script ends by exec'ing that rather than a path of our own. Measured on
# K0005169: the subprocess path alone, with nothing able to execute, is enough
# to stop that unit rendering, while it renders perfectly with no switches of
# ours - so the way in has to avoid that switch, not work around it.
NEEDS_ARGV0 = ("wrapped", "wrapzygote", "wrapgpu", "wraputility", "ppapi")

# What the older firmware says when a subprocess cannot be launched. Counted
# per round, because the count is the difference between "it did not fire" and
# "it fired and took the browser down with it".
TELLS = (
    ("native service", "unsupported native service"),
    ("gpu launch failed", "Failed to launch GPU process"),
    ("renderer died", "Rendering Process has terminated"),
    ("load aborted", "ERR_ABORTED"),
    ("app failed", "FAIL_INTERNAL"),
)


def switches(way, flag, server, port, cdp_port=PORT, name=None):
    """The switch string for one way in, script and all.

    The download is the same chain the payload uses - every way in turn, with
    its complaints kept in a file - because a round that cannot download looks
    exactly like a round where nothing ran, and that is the distinction this
    whole command exists to make.
    """
    # --enable-automation makes `Browser.getBrowserCommandLine` answer, which
    # is the only way to see what the launcher did with what we stored - and
    # it answers on a unit whose renderers are all dying, which is the unit
    # this command exists for.
    # FILE_ACCESS does nothing unless a file:// page is loaded, which only
    # this tool does, and it is what lets the unit's own binaries come back
    # in the same run - every separate run costs three minutes of waiting for
    # the hub to release the session the last one used.
    parts = ["--remote-debugging-port=%d" % cdp_port, control.AUTOMATION,
             control.FILE_ACCESS]
    parts += [s % {"flag": flag} for s in way]
    out = " ".join(parts)
    if name in NEVER_SCRIPT:
        return out
    if name in ALWAYS_SCRIPT or any("prefix" in s or "launcher" in s for s in way):
        # Where the flag file arrives through the prefix, the browser is
        # already $1 and exec'ing a path of our own would drop the renderer's
        # own arguments.
        if name in ALWAYS_SCRIPT:
            run = "true"          # nothing to hand the arguments to
        else:
            run = '"$@"' if name in NEEDS_ARGV0 else '%s "$@"' % control.BROWSER_BINARY
        # The trap first, the same as the payload: on a firmware that stores
        # less of the switch file than it was given, it is the handoff at the
        # end that gets lost, and these rounds run on the firmwares nothing is
        # known about.
        out += (" ;trap 'exec %s' 0;%s;sh %s;exec %s;"
                % (run, control.fetch_command("chain", server, port,
                                              err=control.ERR_PATH),
                   control.SCRIPT_PATH, run))
    return out


# Read-only CLI commands worth the one login they cost, with why. `system
# messages` is the one that matters: it is the hub's own log, and it does not
# need this computer to be reachable on udp/5514 the way the syslog stream
# does - which is one of the two reasons a run comes back with nothing.
HARVEST = (
    ("system messages", "the unit's own log, from the unit itself"),
    ("system netstat", "what is listening, so two browsers over one "
                       "debugging port show up as two"),
    ("system checkcorefiles", "whether anything on it has been dumping core"),
    ("show version", "the firmware, as the CLI spells it"),
    ("devtools show-cmdline-switch", "what is stored right now"),
)
# How much of the hub's own log to keep. Its own dump can be thousands of
# lines and the end is the part that is about this run.
HARVEST_LINES = 400


def harvest(session, out):
    """Read what the CLI gives for free, on a session already open.

    Never on a session of its own: epsh holds one for about three minutes
    after use, so a login for these reads is three minutes the first round
    then spends waiting for our own hold to expire.
    """
    log.step("what the unit's own CLI says")
    for cmd, why in HARVEST:
        try:
            got = session.run(cmd, total=45, require=False) or ""
        except Exception as e:
            got = "(failed: %s)" % str(e)[:120]
        lines = got.splitlines()
        if len(lines) > HARVEST_LINES:
            got = "\n".join(["(the first %d of %d lines dropped)"
                             % (len(lines) - HARVEST_LINES, len(lines))]
                            + lines[-HARVEST_LINES:])
        out.append((cmd, got))
        log.info("%-28s %d bytes" % (cmd, len(got)))
        log.debug("%s -> %s" % (cmd, got[:400].replace("\n", " | ")))
    return out


def what_was_left(host):
    """What an earlier run left on the unit, read before this one clears it.

    The trace file is the only thing that separates "the shell ran and could
    not download" from "nothing ran at all", and the restart before the first
    round takes /tmp with it. Nothing is set and nothing is executed: this
    only reads, and only if a browser is already answering.
    """
    out = {}
    if not control.browser_answers(host, PORT):
        log.debug("no browser on tcp/%d yet, so nothing to read first" % PORT)
        return out
    log.step("what the last run left on this unit")
    got = peek.read_now(host, [control.ERR_PATH, control.SCRIPT_PATH,
                               "/etc/init.d/vh-gui"]
                        + list(control.FLAG_PATHS), port=PORT) or {}
    named = peek.switch_file_from_script(got.get("/etc/init.d/vh-gui") or "")
    if named:
        out["switch_file"] = named
        peek.remember(host, named)
        log.info("this unit keeps its switch file at %s" % named)
    err = (got.get(control.ERR_PATH) or "").strip()
    if err.startswith(control.SHELL_RAN):
        said = err[len(control.SHELL_RAN):].strip()
        log.ok("a shell in this unit's switch file HAS run: %s holds the mark "
               "an earlier run wrote" % control.ERR_PATH)
        if said:
            log.warn("and its download said: %s"
                     % said.replace(chr(10), " | ")[:300])
        else:
            log.info("and it said nothing about the download, so that is as "
                     "far as it got")
    elif err:
        log.info("%s holds something that is not ours: %s"
                 % (control.ERR_PATH, err[:120]))
    else:
        log.info("no trace of an earlier payload's shell on this unit")
    for path, text in got.items():
        if text:
            out["before this run, %s" % path] = text
    argv, why = control.browser_argv(host, PORT)
    if argv:
        out["before this run, the browser's argv"] = " ".join(argv)
        log.info("its browser is running with %d arguments" % len(argv))
    else:
        log.debug("the browser would not say its command line: %s" % why)
    return out


def fetch_binaries(host, ctl, outdir, paths=None):
    """Copy the unit's own browser and busybox here, on the page this round
    left open. Returns {path: local file}.

    Off the unit, those two answer what no round can: what its wal-e does
    with the quotes in the switch file, where it keeps that file, and whether
    its busybox has a `wget` applet - which every download in the payload
    goes through.
    """
    out = {}
    try:
        pages = [t for t in peek.targets(host, port=PORT)
                 if t.get("webSocketDebuggerUrl")]
    except Exception as e:
        log.debug("no page to copy anything with: %s" % e)
        return out
    if not pages:
        return out
    log.step("copying this unit's own binaries here, to read offline")
    cdp = peek.Cdp(pages[0]["webSocketDebuggerUrl"], timeout=90.0)
    try:
        for path in (paths or peek.WORTH_PULLING):
            try:
                local = peek.pull_one(cdp, ctl, path, outdir)
            except Exception as e:
                log.warn("%s did not come off: %s" % (path, str(e)[:120]))
                continue
            if local:
                out[path] = local
    finally:
        try:
            cdp.close()
        except Exception:
            pass
    return out


def look_around(host, passwords):
    """Read the unit's own files through the browser this round left open.

    Nothing is executed and nothing is changed: the round already set the
    debugging port, and a `file://` page renders what it is pointed at.
    Returns {path: text}, with the switch file's real path under
    "switch_file" when the unit named it.
    """
    log.step("what the unit says about itself, through its own browser")
    got = peek.read_now(host, list(peek.DEFAULT)) or {}
    if not got:
        log.info("nothing on its debugging port would read a file, so none of "
                 "this could be read")
        return got
    named = peek.say_findings(got)
    if named:
        got["switch_file"] = named
        peek.remember(host, named)
    return got


def _wae(host):
    """Which web engine this unit runs, with no credentials. None if it will
    not say."""
    try:
        if not dapi.reachable(host, timeout=3.0):
            return None
        with dapi.Dapi(host, timeout=10.0) as d:
            return d.value("Device.WAEVersion")
    except Exception as e:
        log.debug("could not read the web engine version: %s" % e)
        return None


def _scratch():
    """Where a run's own temporary files go: never the user's temp folder.

    A run that is interrupted leaves its directory behind, and on at least one
    machine every file left in temp costs seconds of the next sign-in.
    """
    where = os.path.join(state.data_root(), "run")
    try:
        os.makedirs(where, exist_ok=True)
        return where
    except OSError:
        return None       # tempfile's own default, which is better than dying


def _fits(text):
    return len(text) <= control.SWITCH_LIMIT


# How long to wait for a unit to come back, and then for its GUI to be worth
# talking to. dropbear answers long before the launcher does.
BACK_WAIT = 240
SETTLE = 60


def _restart_and_wait(host):
    """Restart the unit over its control channel and wait for it to be ready.

    No credentials, no shell: `configuration.rebootDevice`. Returns False if
    it never came back, which makes the next round not-tested rather than a
    finding about the unit.
    """
    try:
        chan = dapi.Dapi(host, timeout=25.0)
    except Exception as e:
        log.warn("no control channel to restart the unit with: %s" % str(e)[:80])
        return False
    try:
        with chan as d:
            d.reboot()
    except Exception as e:
        log.warn("the restart was refused: %s" % str(e)[:80])
        return False
    log.info("restarting the unit, so the next round starts from a browser "
             "that works")
    time.sleep(20)
    waited = 20
    while waited < BACK_WAIT:
        time.sleep(10)
        waited += 10
        if identify.tcp_open(host, 22, 3.0) and dapi.reachable(host, timeout=3.0):
            # tcp/22 and the control channel are both up well before the
            # launcher will take a shell session, so give it that too
            time.sleep(SETTLE)
            log.ok("the unit is back after %ds" % (waited + SETTLE))
            return True
    log.warn("the unit did not come back in %ds" % BACK_WAIT)
    return False


class Round:
    """What one way in did, in the three terms that cannot be confused."""

    def __init__(self, name, why, sent, can_exec=False, passwords=None):
        # Needed to borrow a working browser when this round's own has no
        # page, which is exactly when the trace matters.
        self.passwords = list(passwords or [])
        # Whether this way could execute anything at all. `plain` and `subpath`
        # cannot, by design - they are there to show what the unit does without
        # a hook - so "nothing executed" is the expected result for them and
        # never evidence that the unlock is impossible.
        self.can_exec = can_exec
        self.name = name
        self.why = why
        self.sent = sent
        self.fetched_page = 0
        self.rendered = []
        self.ran_script = 0
        self.tells = {}
        self.skipped = None
        self.set_ok = False
        self.drew_ok = False
        # Did this round start from a browser that works? A round that
        # followed one which broke the browser is not evidence about the unit.
        self.started_clean = True
        # What the unit's own trace file said after this round: 'ran' when the
        # shell in the switch file ran, with whatever the download complained
        # about, or None when there was no trace to read.
        self.shell_ran = None
        self.shell_said = ""
        # The browser's own command line, and what this firmware did to the
        # switches we stored - read from the browser, not inferred from
        # whether a renderer lived.
        self.argv = None
        self.argv_why = None
        self.split = []
        # The hub's own record of the child processes this round launched.
        self.children = []

    @property
    def tested(self):
        """Did this round actually happen? A round that did not proves nothing.

        Both halves have to have worked: the switches have to reach the hub,
        and the hub has to have been given a page to draw. Measured on
        K0005169, whose `core_services` was down for two of the five rounds -
        the app URL was never set, nothing was ever fetched, and the round
        reported "nothing happened", which reads as a finding about the unit
        and is not one.
        """
        return (self.set_ok and self.drew_ok and self.started_clean
                and not self.skipped)

    @property
    def verdict(self):
        if self.skipped:
            return self.skipped
        if not self.set_ok:
            return "NOT TESTED - the hub never took the switches"
        if not self.drew_ok:
            return ("NOT TESTED - the unit's control channel was down, so it "
                    "was never given a page to draw")
        if not self.started_clean:
            return ("NOT TESTED - the previous round left this unit's browser "
                    "broken and it could not be restarted, so this says "
                    "nothing about this way in")
        if self.ran_script:
            return "THE WAY IN - the switch file executed"
        # The one distinction that cannot be made from off the unit: a shell
        # that ran and could not download looks the same as nothing running.
        if self.shell_ran:
            return ("THE WAY IN, but nothing could be downloaded - the shell "
                    "in the switch file ran")
        if self.rendered:
            return "renders, but nothing executed"
        if self.fetched_page:
            return "fetched the page but never rendered it"
        if self.tells.get("renderer died"):
            return "took the browser down"
        return "nothing happened"


def run(host, passwords, seconds=75, out=None, only=None, fresh=True):
    """Try each way into the browser and say what the unit did with each."""
    log.step("which way into this unit's browser works")
    log.info("this changes the browser's switches and three settings, restores "
             "both at the end, and never touches the flash")

    try:
        log.info(identify.describe(discover.one(host)))
    except Exception as e:
        log.debug("could not describe %s first: %s" % (host, e))

    rounds = []
    lines = []
    told = []
    # The free CLI reads go on the first session this run opens, whichever it
    # is: the one that clears the switches before the restart, or the first
    # round's own.
    harvested = False
    seen = {}
    looked = False
    # The path the payload has to be written to. Taken from the unit itself
    # the moment it will say, rather than assumed for every round - and the
    # unit says which web engine it runs before anything is armed, which is
    # the whole question: each generation's wal-e reads a different file, and
    # a round pointed at the other one means nothing at all.
    flag = control.flag_path_for_wae(_wae(host)) or control.FLAG_PATH
    with syslog.Capture(host, on_line=lines.append, loud=True) as cap:
        # A serve directory of its own: `Control` falls back to the working
        # directory, which once left the page it serves sitting in the repo.
        servedir = tempfile.mkdtemp(prefix="probe-", dir=_scratch())
        with control.Control(host, port=8399, servedir=servedir,
                             uploaddir=servedir) as ctl:
            url = "http://%s:%d/oob" % (ctl.advertise, ctl.port)
            was = _settings_now(host)
            try:
                seen.update(what_was_left(host))
                if seen.get("switch_file"):
                    flag = seen["switch_file"]
                wanted = [w.strip() for w in only.split(",")] if only else None
                # Before the first round as well, so the baseline is from a
                # fresh boot whatever an earlier run left armed on the unit.
                dirty = fresh
                for name, way, why in WAYS:
                    if wanted and name not in wanted:
                        continue
                    sent = switches(way, flag,
                                    ctl.advertise, ctl.port, name=name)
                    r = Round(name, why, sent, passwords=passwords,
                              can_exec=name not in NEVER_SCRIPT
                              and any("prefix" in w or "launcher" in w
                                      for w in way))
                    rounds.append(r)
                    if not _fits(sent):
                        r.skipped = ("too long for this hub (%d of %d characters)"
                                     % (len(sent), control.SWITCH_LIMIT))
                        log.warn("%s: %s" % (name, r.skipped))
                        continue
                    if dirty and fresh:
                        # Clear our switches first, so it comes back up with
                        # nothing of ours on its command line. The free reads
                        # ride on this session, and before the restart, which
                        # is what takes the unit's own log with it.
                        _set_switches(host, passwords, control.CLEAR,
                                      also=None if harvested else told)
                        harvested = harvested or bool(told)
                        r.started_clean = _restart_and_wait(host)
                        dirty = False
                        if not r.started_clean:
                            log.warn("%s: %s" % (name, r.verdict))
                            continue
                    _one(host, ctl, passwords, r, url, lines, seconds,
                         also=None if harvested else told)
                    harvested = harvested or bool(told)
                    if r.rendered and not looked:
                        # This round left a browser with a page, which is the
                        # only thing the reads below need. Merged rather than
                        # assigned: what the last run left on the unit was read
                        # before this one started and must not be dropped.
                        looked = True
                        found = look_around(host, passwords)
                        seen.update(found)
                        if found.get("switch_file"):
                            flag = found["switch_file"]
                        # And the binaries, which answer offline what no
                        # round can answer at all.
                        where = os.path.dirname(os.path.abspath(
                            out or _once(host))) or "."
                        for p, local in fetch_binaries(host, ctl, where).items():
                            seen["copied, %s" % p] = local
                    # Written after every round: two runs on the unit this
                    # exists for ended before the end and left nothing to
                    # send on.
                    _write(rounds, host, out, told, seen)
                    # A round that did not draw leaves the launcher restarting
                    # the browser, and the next round would inherit that.
                    dirty = not r.rendered
            finally:
                log.step("putting this unit back")
                _restore(host, passwords, was)
    shutil.rmtree(servedir, ignore_errors=True)
    _report(rounds, host, out, told, seen)
    return rounds



def _set_switches(host, passwords, text, tries=2, also=None):
    """Set the browser's switches, on a session of this round's own.

    One session for the whole probe does not last: after two or three commands
    the hub shows its prompt and stops reading, and every round after that is
    lost - measured on K0008009, where the two most interesting ways in were
    the ones that never got set. A session each costs a login and works.
    """
    for n in range(tries):
        session = None
        try:
            session, _pw = cli.login(host, passwords)
            session.run("devtools set-cmdline-switch %s" % cli.quote_arg(text),
                        total=30, require=False)
            if also is not None:
                # After the switch, never before: a session here stops reading
                # after two or three commands, and losing a read costs a line
                # of the report while losing the switch costs the round.
                harvest(session, also)
            return True
        except Exception as e:
            log.debug("setting the switches (%d of %d): %s" % (n + 1, tries, e))
        finally:
            if session is not None:
                try:
                    session.close()
                except Exception:
                    pass
        if n + 1 < tries:
            time.sleep(20)
    return False


def _one(host, ctl, passwords, r, url, lines, seconds, also=None):
    log.step("%s - %s" % (r.name, r.why))
    log.debug("switches: %s" % r.sent)
    before = (ctl.oob_fetches, ctl.script_fetches, len(ctl.page_marks), len(lines))
    r.set_ok = _set_switches(host, passwords, r.sent, also=also)
    if not r.set_ok:
        # Watch anyway: the command may have reached the hub and only the
        # read-back failed, which is how an earlier run threw away its own
        # best result as "not tested".
        log.warn("the hub would not confirm the switches, so this round is "
                 "not evidence about the unit either way")
    r.drew_ok = _draw(host, url)
    if not r.drew_ok:
        log.warn("this unit was never given a page to draw, so this round is "
                 "not evidence about it either way")
    waited = 0
    while waited < seconds:
        time.sleep(5)
        waited += 5
        if ctl.script_fetches > before[1]:
            log.ok("the switch file executed - this is the way in")
            break
    # Counted before anything is read off it: what the round did is what the
    # readings below are interpreted against.
    r.fetched_page = ctl.oob_fetches - before[0]
    r.ran_script = ctl.script_fetches - before[1]
    r.rendered = list(ctl.page_marks[before[2]:])
    r.argv, r.argv_why = control.browser_argv(host, PORT)
    if r.argv:
        r.split = control.how_it_split(r.sent, r.argv)
        log.info("its browser was started with %d arguments" % len(r.argv))
        for tok, verdict in r.split:
            if verdict != "whole":
                log.warn("    %-8s %s" % (verdict, tok[:120]))
            else:
                log.debug("    %-8s %s" % (verdict, tok[:120]))
    else:
        log.debug("the browser would not say what it was started with: %s"
                  % r.argv_why)
    r.children = job.child_report(lines[before[3]:], rendered=bool(r.rendered))
    for line in r.children:
        log.info("    %s" % line)
    if r.can_exec and not r.ran_script:
        _read_trace(host, r)
    for label, needle in TELLS:
        n = sum(1 for l in lines[before[3]:] if needle in l)
        if n:
            r.tells[label] = n
    log.info("%s: %s" % (r.name, r.verdict))
    for label, n in sorted(r.tells.items()):
        log.info("    %-18s %d" % (label, n))


def _read_trace(host, r):
    """Ask the unit whether the shell in its switch file ran.

    Read through the browser's own debugging port, which this round opened:
    nothing is executed and nothing is changed. The switch file writes one
    byte into its trace file before it tries to download anything, so the
    file's first byte is the answer, and the rest is the download's complaint.
    """
    got = peek.read_now(host, [control.ERR_PATH], port=PORT)
    if not got:
        # The state the trace exists for: this round's browser has no page,
        # so nothing on its debugging port will read a file. /tmp outlives a
        # browser restart, so lend it the debugging port alone for a moment
        # and read the trace with a browser that works.
        log.info("nothing on its debugging port would read the trace, so "
                 "borrowing a browser that works")
        try:
            got = peek.run(host, r.passwords or [], paths=[control.ERR_PATH],
                           cmdline=False, find=False) or {}
        except Exception as e:
            log.debug("could not borrow a browser: %s" % e)
            got = {}
    err = got.get(control.ERR_PATH)
    if err is None:
        log.debug("no trace file to read on %s" % host)
        return
    if not err.strip().startswith(control.SHELL_RAN):
        return
    r.shell_ran = True
    r.shell_said = err.strip()[len(control.SHELL_RAN):].strip()
    log.ok("the shell in the switch file ran on this unit")
    if r.shell_said:
        log.warn("and its download said: %s"
                 % r.shell_said.replace(chr(10), " | ")[:300])


def _draw(host, url, tries=4, gap=15.0):
    """Point the app at the page we are lending. True once it has taken it.

    Retried: on the unit this was written for, `core_services` goes away and
    comes back during a run, and a single refusal there silently turned two
    rounds into no test at all.
    """
    chan = None
    for n in range(tries):
        try:
            chan = dapi.Session(host, timeout=25.0)
            break
        except Exception as e:
            log.debug("no control channel to point the app with (%d of %d): %s"
                      % (n + 1, tries, e))
            if n + 1 < tries:
                time.sleep(gap)
    if chan is None:
        return False
    ok = False
    try:
        for name, value in (("Device.SetupCompleted", True),
                            ("Dvms.HubApp.Url", url),
                            ("Dvms.HubApp.OobUrl", url)):
            try:
                chan.set_value(name, value)
                if name == "Dvms.HubApp.Url":
                    ok = True       # the one that decides what is drawn
            except Exception as e:
                log.debug("%s: %s" % (name, e))
        # One restart, never a start as well: on WAE 67 they are not the same
        # call, and asking for both leaves two browsers fighting over the
        # debugging port.
        try:
            chan.call("appManager", "restartWale")
        except Exception as e:
            log.debug("appManager.restartWale: %s" % e)
        return ok
    finally:
        chan.close()


def _settings_now(host):
    out = {}
    try:
        with dapi.Dapi(host, timeout=25.0) as d:
            for name in ("Device.SetupCompleted", "Dvms.HubApp.Url",
                         "Dvms.HubApp.OobUrl"):
                if d.real_name(name) is not None:
                    out[name] = d.value(name)
    except Exception as e:
        log.debug("could not read the app settings first: %s" % e)
    return out


def _restore(host, passwords, was):
    if _set_switches(host, passwords, control.CLEAR):
        log.info("the browser's switches are cleared")
    else:
        log.warn("could not clear the browser's switches; any later run of any "
                 "command clears them")
    if not was:
        return
    try:
        chan = dapi.Session(host, timeout=25.0)
        try:
            for name, value in was.items():
                chan.set_value(name, "" if value is None else value)
            log.info("the app settings are back to what they were")
        finally:
            chan.close()
    except Exception as e:
        log.debug("could not put the app settings back: %s" % e)


def _conclusion(rounds):
    """What this run is entitled to say, as (how loud, what).

    Worked out before anything is written, and never with a `return` in the
    middle of writing the report: an early one skipped the file this whole
    exercise exists to produce.
    """
    if not any(r.tested for r in rounds):
        return ("fail", "not one way in was actually tried, so this run says "
                        "nothing about the unit. Do not read the lines above "
                        "as findings.")
    winners = [r for r in rounds if r.ran_script]
    if winners:
        return ("ok", "this unit can be unlocked through: %s"
                      % ", ".join(r.name for r in winners))
    # A shell that ran and could not download is a way in that works with a
    # transport that does not - a different thing entirely from a firmware
    # that will not run what we store for it, and the one this command used
    # to report as "renders, but nothing executed".
    shells = [r for r in rounds if r.shell_ran]
    if shells:
        said = next((r.shell_said for r in shells if r.shell_said), "")
        return ("warn", "this unit DOES run what we store for it (%s) and could "
                        "not download anything from this computer. The way in "
                        "works; what failed is the transport%s"
                        % (", ".join(r.name for r in shells),
                           ": %s" % said.replace(chr(10), " | ")[:200]
                           if said else ", and the unit said nothing about why"))
    # The subpath round read the right way round: with it set, every child is
    # exec'd from a file with no execute bit, so a unit that still renders is
    # one whose browser never looked at the switch - and the shipped shape
    # needs it.
    sub = next((r for r in rounds if r.name == "subpath" and r.tested), None)
    if sub is not None and sub.rendered:
        return ("warn", "this unit's browser renders with "
                        "--browser-subprocess-path pointing at a file it "
                        "cannot execute, so it is ignoring that switch. No way "
                        "in that needs it can work here, and the quoted shapes "
                        "are the only ones left.")
    drew = [r for r in rounds if r.rendered]
    hooks = [r for r in rounds if r.can_exec and r.tested]
    if drew and not hooks:
        return ("ok", "this unit's browser renders (%s). No way of executing "
                      "anything was tried in this run, so nothing here says "
                      "whether the unlock can get root on it."
                      % ", ".join(r.name for r in drew))
    if drew:
        return ("warn", "this unit's browser renders (%s) but none of the %d "
                        "ways of executing anything that were tried worked. "
                        "The unlock cannot get root on this firmware yet."
                        % (", ".join(r.name for r in drew), len(hooks)))
    if not any(r.tested for r in rounds if r.name == "plain"):
        return ("warn", "nothing rendered in any round that ran, but the "
                        "baseline round - the one that sends no switches of "
                        "ours - was never actually tried, so this does not "
                        "say whether the unit renders on its own. Run "
                        "`probe --only plain` when its control channel is up.")
    return ("warn", "this unit's browser never rendered anything, not even "
                    "with no switches of ours at all - which is upstream of "
                    "this tool")


_ONCE = {}


def _once(host):
    """One report path per run, so writing it per round overwrites itself."""
    if host not in _ONCE:
        _ONCE[host] = report_path()
    return _ONCE[host]


def report_path():
    """Where the report goes when nobody says. Beside the program if it can."""
    base = (state.program_dir() if state._writable(state.program_dir())
            else state.data_root())
    return os.path.join(base, NAME % time.strftime("%Y%m%d-%H%M%S"))


def _report(rounds, host, out, told=(), seen=None):
    log.step("what this unit does with each way in")
    for r in rounds:
        log.info("%-9s %s" % (r.name, r.verdict))
    how, what = _conclusion(rounds)
    {"ok": log.ok, "warn": log.warn, "fail": log.fail}[how](what)
    path = _write(rounds, host, out, told, seen)
    if path:
        log.ok("written to %s" % path)
        log.info("send that file - it names no password")


def _write(rounds, host, out, told=(), seen=None):
    """Put everything known so far in the file. Returns where, or None."""
    _, what = _conclusion(rounds)
    out = out or _once(host)
    nl = chr(10)
    try:
        with open(out, "w", encoding="utf-8", newline=nl) as f:
            f.write("probe of %s%s%s" % (host, nl, nl))
            for r in rounds:
                f.write("%-9s %s%s" % (r.name, r.verdict, nl))
                f.write("          %s%s" % (r.why, nl))
                if r.shell_said:
                    f.write("          the unit's download said: %s%s"
                            % (r.shell_said.replace(nl, " | ")[:400], nl))
                f.write("          sent: %s%s" % (r.sent, nl))
                f.write("          page fetched %d, rendered %s, script run %d%s"
                        % (r.fetched_page, r.rendered or "no", r.ran_script, nl))
                if r.argv:
                    f.write("          the browser was started with: %s%s"
                            % (" ".join(r.argv), nl))
                    for tok, verdict in r.split:
                        f.write("            %-8s %s%s" % (verdict, tok, nl))
                elif r.argv_why:
                    f.write("          the browser would not say what it was "
                            "started with: %s%s" % (r.argv_why, nl))
                for line in r.children:
                    f.write("          %s%s" % (line, nl))
                for label, n in sorted(r.tells.items()):
                    f.write("          %-18s %d%s" % (label, n, nl))
                f.write(nl)
            f.write("%s%s%s" % (what, nl, nl))
            for path, text in sorted((seen or {}).items()):
                f.write("---- %s%s%s%s" % (path, nl, (text or "").rstrip(), nl))
                f.write(nl)
            for cmd, text in told or ():
                f.write("---- %s%s%s%s" % (cmd, nl, (text or "").rstrip(), nl))
                f.write(nl)
        return os.path.abspath(out)
    except OSError as e:
        log.warn("could not write the report to %s: %s" % (out, e))
        return None
