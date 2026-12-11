"""One unit, from an address on the network to a fixed BIOS. The one button.

A resumable state machine. Every step records what it did in the unit's state
file, every step is safe to run again, and nothing is rebooted until what was
written has been read back and compared.

Ported from the hand-driven tool's phases rather than rewritten: the order of
operations here was worked out against real hardware and several parts of it are
counter-intuitive. The comments that say why are kept with them.
"""
import contextlib
import json
import os
import re
import time
import uuid

from . import (biosfix, blobs, cli, control, dapi, identify, log, peek, pukey,
               splash, stage, state, syslog)

CDP_PORT = 9222
MICROCODE_BLOB = "ucode-06-4e-03.bin"
GUI_BINARY = control.BROWSER_BINARY

# Where the control-channel relay keeps its pid, so a run can take it away
# again rather than leave a listening socket on somebody's unit.
RELAY_PIDFILE = "/tmp/.dvh-relay.pid"

# What serves the unit's own control channel, and how to start it again when
# it is not running. The init script's `start` case is `/usr/bin/core_services
# &` and nothing else; its `restart` case flushes VLANs and routing rules
# first, which is never done here.
CORE_INIT = "/etc/init.d/vh-core-services"
CORE_BIN = "/usr/bin/core_services"

HUB_LEFTOVERS = (
    "/usr/dolby/data/flashrom", "/tmp/.dvh-agent", "/tmp/.dvh-agent.pid",
    RELAY_PIDFILE, "/tmp/.dvh-relay.log",
    control.SCRIPT_PATH, control.ERR_PATH, "/tmp/.k",
    # What the borrowed interpreter said if it would not start, and the count
    # of agent starts. Both were being left on the unit; the tree the
    # interpreter lives in cannot go here, because the agent may be running
    # out of it - a detached rm in `finish` takes that away instead.
    control.PY_ERR, "/tmp/.dvh-starts",
    # markers the hand-driven work that came before this tool left behind
    "/usr/dolby/data/ROOTED", "/usr/dolby/data/RECON", "/usr/dolby/data/FLASH_LOG",
    "/usr/dolby/data/flash_read.bin", "/tmp/agent.sh", "/tmp/.flagent.pid",
)


class Options:
    """Everything a run can be told. The defaults are what the button uses."""

    def __init__(self, **kw):
        # "auto" means the deepest fix this build can manage: full mode where
        # the module rebuilder is present, nvram mode otherwise. There is no
        # reason to make somebody choose - the deeper one is what stops the
        # setup password coming back when the coin cell dies.
        self.mode = "auto"
        self.writer = "auto"
        self.yes = False
        self.confirm = None          # fn(question) -> bool; None means use `yes`
        self.wait = 420
        self.tries = 3
        self.port = 8399
        # Ask the unit to stream its own log here for the length of the run.
        # Off by default because it needs another port open; on, it is the
        # fastest way to find out why a unit misbehaves.
        self.syslog = False
        self.keep_bios_lock = False
        self.keep_pk = False
        self.flashrom = None
        self.password = []
        self.password_file = None
        self.serial = None
        # Where this unit keeps the browser's switch file. None means the
        # usual place; a firmware that moved it needs telling, because naming
        # a path that is not there looks exactly like a payload that never ran.
        self.flag_path = None
        # Which way the payload downloads. None means all of them in turn,
        # which is what a run wants; naming one is for finding out which of
        # them a unit can do.
        self.fetch = None
        # Which way into the browser to use, instead of what a run walks by
        # itself. For trying a shape on a firmware nothing is known about.
        self.shape = None
        # Send the Python this tool carries even to a unit that has one of its
        # own. A firmware with none gets it regardless; this is how that
        # delivery is proven on a unit that does have one.
        self.bring_python = False
        self.refresh = False
        self.fresh_payload = False
        self.keep_payload = False
        self.keep_agent = False
        self.keep_cdp = False
        self.no_cdp = False
        self.no_gui_restart = False
        self.no_write = False
        self.boot_order = True
        # Write a reference whose descriptor or GbE say it came off a different
        # board. Off: that is almost always a mistyped path, not an intention.
        self.any_reference = False
        self.microcode = True
        self.reboot = None
        self.state_dir = None
        for k, v in kw.items():
            if not hasattr(self, k):
                raise TypeError("no such option: %s" % k)
            setattr(self, k, v)
        if self.mode == "auto":
            from . import biosfix
            self.mode = "full" if biosfix.full_mode_available() else "nvram"
        if self.state_dir is None:
            self.state_dir = os.path.join(state.data_root(), "hubs")
        if self.flashrom is None:
            self.flashrom = blobs.path("flashrom-x86_64")


# The two ways `_why_no_agent` says "the browser never ran it". Matched rather
# than typed out twice, so the message and the test for it stay together.
NO_AGENT = re.compile(r"never checked in|never connected to this computer")

# What the unit's own log says when its browser cannot start a child, and what
# each one means. Counted rather than quoted: one of these lines is a passing
# complaint and forty of them are the answer.
HUB_TELLS = (
    ("unsupported native service",
     "its browser tried to start the renderer as a native service and its own "
     "build does not support that. Nothing this tool stores can help with "
     "that - it is upstream of the payload"),
    ("Rendering Process has terminated",
     "its renderer died, over and over, so there was never anything for the "
     "payload to run in"),
    ("Failed to launch GPU process",
     "its GPU process would not start either"),
    ("Address already in use",
     "two browsers were fighting over the debugging port"),
    ("FAIL_INTERNAL",
     "its app kept failing its own watchdog, which is what makes the launcher "
     "restart the browser"),
)


# How every CEF process in the hub's log announces its own command line.
# `wal-e` logs it from the CEF callback that every process gets, so the line
# appears once per process, under that process's own pid.
CEF_ARGS = re.compile(r"CEF : ([a-z-]*), args: (.*)$")


def child_launches(lines):
    """Which of the browser's children reached CEF code, and how.

    Returns {type: [argv0, ...]} with the browser itself under "browser".
    The syslog truncates these lines well before our own switches appear, so
    what is read here is the beginning: the process type and the program.
    """
    out = {}
    for ln in lines:
        m = CEF_ARGS.search(ln.rstrip())
        if not m:
            continue
        kind = m.group(1) or "browser"
        args = m.group(2).strip()
        out.setdefault(kind, []).append(args)
    return out


def child_report(lines, rendered=None):
    """What the child launches add up to, as lines worth printing.

    `rendered` is whether anything was drawn, because a renderer that never
    announced itself means opposite things either way: a browser that forks
    its renderers from the zygote never re-execs them, so they never reach the
    callback that logs a command line - measured on K0008009, which rendered
    our page perfectly and announced no renderer at all.
    """
    got = child_launches(lines)
    if not got:
        return []
    out = []
    for kind in sorted(got):
        shots = got[kind]
        argv0 = sorted({a.split(" ", 1)[0] for a in shots})
        out.append("%-12s %d started, as %s" % (kind, len(shots),
                                                ", ".join(argv0)))
    if "renderer" in got:
        if any("--no-zygote" in a for a in got["renderer"]):
            out.append("the renderers carry --no-zygote, which this browser "
                       "only adds when a renderer command prefix was accepted")
    elif rendered:
        out.append("no renderer announced itself although the page was drawn, "
                   "which is a browser forking them from its zygote - so no "
                   "renderer command prefix was applied")
    elif rendered is None:
        out.append("no renderer announced itself, which is what both a browser "
                   "that forks them from its zygote and one whose renderers "
                   "die before they start look like")
    else:
        out.append("no renderer announced itself and nothing was drawn, so "
                   "either none was launched or none got far enough to become "
                   "one")
    return out


def read_hub_log(lines):
    """What the unit's own log says about why nothing ran, as (label, n, why).

    Only the ones that turned up. A count is the point: `probe` has counted
    these since 0.1.27 and an unlock run was throwing the same lines away.
    """
    out = []
    for needle, why in HUB_TELLS:
        n = sum(1 for ln in lines if needle in ln)
        if n:
            out.append((needle, n, why))
    return out

# How much of the switch file `devtools show-cmdline-switch` will show. Beyond
# this its own output stops, so a read-back this long that matches as far as it
# goes is a whole payload, not a truncated one. Measured at 256 on WAE 72.
READBACK_SHOWS = 250


def readback_verdict(pay, stored, shows=READBACK_SHOWS):
    """What reading the switch file back through the CLI actually proves.

    `devtools show-cmdline-switch` truncates its own output at about 256
    characters while the file holds every byte: rulers of 240 to 320 characters
    written through the CLI all came back out of the file identical (measured
    2026-12-07 with root), and a 599-character switch string still took effect
    on the browser. Reading the short display as a short file is what made the
    payload look limited to 245 characters - which left no room in it for a
    second way to download, the one thing a unit turned out to need.
    """
    if stored is None:
        return "unknown"
    if not stored:
        return "empty"
    if stored == pay:
        return "whole"
    if not pay.startswith(stored):
        return "other"
    return "shown" if len(stored) >= shows else "short"


class JobError(Exception):
    """A run stopped for a reason worth showing the user."""


class Job:
    def __init__(self, host, opt=None, on_step=None):
        self.host = host
        self.opt = opt or Options()
        self.on_step = on_step
        self.st = state.State(self.opt.state_dir, host)
        self.facts = {}
        # the unit's own log for this run, when --syslog asked for it
        self.hub_lines = []
        # what the unit itself said about the last silence, from ask_the_unit
        self.hint = None
        # the exact switch string this run last put on the unit
        self.last_payload = None
        # a download the walk has fallen back to, over the option
        self.fetch_override = None
        # the unit's own log, while --syslog is collecting it, so the levels
        # can be put back after a restart takes them away
        self._hublog = None
        # what the hub had done for us when the payload was last written, and
        # which browser was holding the debugging port at that moment. Both
        # are counted for the whole run, so a second attempt needs the line
        # drawn where it began.
        self._progress_was = (0, 0, 0, 0)
        self._browser_was = None
        # whether THIS run armed the one-shot removable boot. Not read from
        # the state file: that remembers every run that ever did, and what
        # the final restart needs to know is whether this one just did.
        self.armed_usb_boot = False
        # whether this run put a relay in front of the unit's own control
        # channel, so it knows to take it away again at the end.
        self.relayed = False
        # whether asking this unit to restart actually restarts it. None until
        # one has been asked for; False turns the shell's quick ladder back
        # into the full one, because the quick one is only justified while
        # restarting is the cheaper cure.
        self.restart_works = None
        # Whether this boot has written the NVRAM stores on the chip. While it
        # is set, the firmware's own copy of NVRAM - which it took at boot and
        # which it serves and writes variables from - no longer matches what
        # is on the flash, and ANY variable write can make it erase a store and
        # put its stale copy back. Cleared only by a restart that came back.
        self.nvram_written = False
        # whether `phase_finish` has already run, so the control block does
        # not tidy up twice
        self.finished = False
        # whether this run has already given epsh its full hold with no
        # restart available, so a third ladder is not spent on the same answer
        self._sat_out_hold = False
        # the switch-file path that has already landed root in this run. Kept
        # per run, not in the state file: a stale one would suppress the
        # path diagnosis on a later run where the path really had moved.
        self.path_proven = None

    # ---- small helpers --------------------------------------------------
    def step(self, name):
        log.step(name)
        if self.on_step:
            self.on_step(self.host, name)

    def ask(self, question):
        if self.opt.confirm is not None:
            return bool(self.opt.confirm(question))
        if self.opt.yes:
            log.info("%s -> yes" % question)
            return True
        # On a terminal, ask the person. The window always answers for itself
        # and `--yes` answers for a script, so this is the one case left: a
        # run somebody is watching, which used to be refused in silence after
        # it had already done every slow part - root, the 16 MB backup and the
        # patch - and then reported itself as having failed.
        if self.can_be_asked():
            try:
                reply = input("%s [y/N] " % question).strip().lower()
            except (EOFError, OSError):
                reply = ""
            if reply in ("y", "yes"):
                log.info("%s -> yes" % question)
                return True
            log.warn("%s -> no" % question)
            return False
        log.warn("%s -> no: nothing can say yes to it. Pass --yes, or run it "
                 "on a terminal where it can ask." % question)
        return False

    @staticmethod
    def can_be_asked():
        """Is there a person at a terminal to answer a question?

        Both ends matter: the question has to be printable and the answer
        readable. A frozen build started by double-clicking has neither, and a
        run under a scheduler or a pipe has no stdin to read.
        """
        import sys
        try:
            return bool(sys.stdin and sys.stdin.isatty()
                        and sys.stdout and sys.stdout.isatty())
        except (AttributeError, ValueError, OSError):
            return False

    def warn_if_it_cannot_write(self):
        """Say before the slow part that this run will stop at the write.

        A run with no `--yes`, no window and no terminal refuses every write -
        and it used to find that out at the end, having spent ten minutes
        getting root, reading 16 MB off the chip and working out the patch,
        before stopping with "not writing" and a failing exit code. On a unit
        that is hard to get at that is the whole visit wasted, so it is said
        at the top instead.
        """
        if self.opt.yes or self.opt.confirm is not None or self.opt.no_write:
            return
        if self.can_be_asked():
            return
        log.warn("this run cannot say yes to anything, so it will stop before "
                 "it writes: nothing can be asked here and --yes was not "
                 "given.")
        log.warn("add --yes to write, or --no-write to say that is what you "
                 "meant. Everything up to the write still happens, which is "
                 "what a diagnostic run wants.")

    def fail(self, msg):
        raise JobError(msg)

    # ---- 2. identify ----------------------------------------------------
    def identify(self):
        if self.st.get("serial") and not self.opt.refresh:
            # Identifying is cached, but which web engine this unit runs
            # decides where the payload points its shell - so a unit
            # identified by an older version, which never read it, is asked
            # once rather than left to find out the expensive way.
            if not self.st.get("wae"):
                self._learn_wae()
            return self.st.d
        self.step("identifying %s" % self.host)
        res = identify.identify(self.host)
        if not res["is_hub"]:
            self.fail("%s is not a Voice Hub: no Dolby hardware address and no device "
                      "certificate" % self.host)
        # The unit will simply tell us, over its own control channel, with no
        # credentials: serial, model, MAC and the software version. That is
        # better than the certificate - it is the same source the CLI reads, and
        # it works on a unit whose certificate cannot be parsed.
        if dapi.reachable(self.host):
            try:
                with dapi.Dapi(self.host) as d:
                    told = d.info()
                sid = identify.serial_id(told.get("serial"))
                if sid:
                    if res.get("serial_id") and sid != res["serial_id"]:
                        log.warn("the unit says serial id %d, its certificate said %d; "
                                 "believing the unit" % (sid, res["serial_id"]))
                    res["serial"], res["serial_id"] = told["serial"], sid
                for k in ("model", "mac"):
                    if told.get(k):
                        res[k] = told[k]
                res["software"] = told.get("software")
                res["devtools"] = told.get("devtools")
                res["uptime"] = told.get("uptime")
                res["wae"] = told.get("wae")
                log.ok("the unit says it is %s-%s running %s, up %ss"
                       % (told.get("model"), told.get("serial"),
                          told.get("software"), told.get("uptime")))
            except dapi.DapiError as e:
                log.debug("the control channel did not answer: %s" % e)

        if self.opt.serial:
            res["serial"] = self.opt.serial.upper()
            res["serial_id"] = identify.serial_id(self.opt.serial)
            log.info("serial taken from the command line")
        self.st.set(serial=res.get("serial"), serial_id=res.get("serial_id"),
                    model=res.get("model"), mac=res.get("mac"), ports=res.get("ports"),
                    cert_subject=res.get("cert_subject"),
                    ssh_banner=res.get("ssh_banner"),
                    software=res.get("software"), wae=res.get("wae"))
        if res.get("wae"):
            self._say_wae(res["wae"])
        log.ok("%s  %s" % (identify.describe(res), res["why"]))
        if not res.get("serial_id"):
            # not fatal: the CLI gives the serial too, and that is the source the
            # power user key is taken from anyway
            log.info("no serial yet; it will be read from the CLI instead")
        return res

    def _learn_wae(self):
        """Which browser build this unit runs, over its own control channel.

        One parameter, no credentials, and it is the whole switch-file
        question: each generation's wal-e carries its own path.
        """
        if not dapi.reachable(self.host, timeout=3.0):
            return None
        try:
            with dapi.Dapi(self.host, timeout=10.0) as d:
                wae = d.value("Device.WAEVersion")
        except Exception as e:
            log.debug("could not read the web engine version: %s" % e)
            return None
        if not wae:
            return None
        self.st.set(wae=wae)
        self._say_wae(wae)
        return wae

    def _say_wae(self, wae):
        known = control.flag_path_for_wae(wae)
        log.info("its web engine is %s, which keeps the browser's switch file "
                 "at %s" % (wae, known or "a path nobody has seen yet - the "
                            "usual one is tried first"))

    # ---- the control server --------------------------------------------
    @contextlib.contextmanager
    def control(self):
        """The server the hub's agent calls home to, and the lock on this unit.

        The lock is here rather than at each command because this is the one
        thing every command that touches the hub goes through. A reboot does
        not: it is the escape hatch, and it goes over the unit's own control
        channel without an agent.
        """
        with state.one_at_a_time(self.host):
            agent_id = self.st.get("agent_id") or uuid.uuid4().hex[:12]
            # Folders of their own. `GET /f/<name>` serves whatever is in
            # the served folder to anyone on the network, and that used to
            # be the folder holding `state.json` - which carries this
            # unit's CLI password - beside the images and the backups.
            serve = os.path.join(self.st.dir, "serve")
            took = os.path.join(self.st.dir, "upload")
            for d in (serve, took):
                os.makedirs(d, exist_ok=True)
            ctl = control.Control(self.host, port=self.opt.port,
                                  prefer=self.st.get("ctl_port"),
                                  servedir=serve, uploaddir=took,
                                  runid=agent_id)
            ctl.bring_python = bool(getattr(self.opt, "bring_python", False))
            self.st.set(ctl_port=ctl.port, agent_id=agent_id)
            try:
                with ctl:
                    yield ctl
            except BaseException as e:
                # Any way out that was not planned - a `FixError` from the
                # patcher, a refused question, Ctrl-C - used to leave a root
                # agent polling this computer for half an hour and 2.5 MB of
                # staged tools on the unit's own storage. Only `JobError` and
                # the normal ending were ever tidied up after.
                if not self.opt.keep_agent and getattr(ctl, "facts", None):
                    self.tidy_after(ctl, e)
                raise
            else:
                if (not self.opt.keep_agent and getattr(ctl, "facts", None)
                        and not self.finished):
                    self.tidy_after(ctl, None)
            finally:
                # Here rather than in `unlock`, because this is the one thing
                # every command that touches the hub goes through. `stockcheck`
                # and `restore` could both change the unit's app settings to
                # make its browser draw and neither put them back, which left a
                # unit pointing at a control server that had stopped listening.
                self._put_settings_back()

    def usable_agent(self, ctl):
        """True when an agent is up and is not being restarted under us.

        An agent in a restart loop answers a quick question and then dies in the
        middle of a long one - a 16 MB flash read, say. The agent counts how many
        have taken its slot since the hub booted, but that count also goes up
        every time this tool legitimately lands a new one, so the count alone
        means nothing: what matters is whether it is still climbing.
        """
        if self.opt.fresh_payload:
            return False
        if getattr(self, "asked_for_an_agent", False):
            # Asked already in this run and nothing answered. Nothing since
            # then could have put one there - a payload is only written after
            # this - and each ask is sixteen seconds of silence. The walk
            # clears this whenever it writes one or restarts the unit.
            log.debug("nothing answered earlier in this run, so not asking again")
            return False
        log.debug("asking whether an agent from an earlier run is still up")
        try:
            facts = ctl.call("facts", timeout=self.PROBE_WAIT)
        except TimeoutError:
            self.asked_for_an_agent = True
            return False      # nothing there, which is the normal case
        if not (facts and facts.get("ok") and facts.get("uid") == 0):
            return False
        pid, starts = facts.get("pid"), facts.get("starts")
        if pid == self.st.get("agent_pid") and starts == self.st.get("agent_starts"):
            return True
        time.sleep(12)
        try:
            again = ctl.call("facts", timeout=45)
        except TimeoutError:
            return False
        if again.get("pid") != pid or again.get("starts") != starts:
            log.warn("the agent is being restarted under us (pid %s->%s, agent number "
                     "%s->%s); replacing the payload through the CLI"
                     % (pid, again.get("pid"), starts, again.get("starts")))
            return False
        self.st.set(agent_pid=pid, agent_starts=starts)
        return True

    def passwords(self):
        explicit = [p for p in (list(self.opt.password or [])
                                + [self.st.get("cli_password")]) if p]
        return cli.candidate_passwords(explicit, self.opt.password_file)

    # ---- 3-5. the CLI, developer mode, root ----------------------------
    def phase_root(self, ctl, attempts=3):
        """Get root, and treat a sulking shell as something to fix, not a failure.

        epsh is the least reliable thing in this whole chain: its few session
        slots, the wedge where it shows a prompt and never reads, the three
        minute hold on a slot that a died session can hold for ever. All of it
        clears on a restart - and since 1s the unit can be restarted over its
        own control channel with no shell and no credentials.

        So a CLI failure is not the end of the run: restart the unit and start
        the phase again. Nothing has been written to the flash at this point, so
        there is nothing to half-undo. Only channel failures are retried this
        way; a hub that refuses the power user key is answered, not rebooted.
        """
        last = None
        shapes = list(control.SHAPE_ORDER)
        if getattr(self.opt, "shape", None):
            shapes = [self.opt.shape]
            log.info("using the %s way into the browser, as asked" % self.opt.shape)
        shape = shapes.pop(0)
        # The ways of downloading the default chain does not already contain.
        # Walked only when the unit itself has said its shell ran and the
        # download failed, which is the one failure another program can mend.
        fetches = [f for f in control.FETCH_ORDER
                   if f != "chain" and f not in control.CHAIN]
        # The CLI retries, the shape changes and the download changes are
        # separate budgets: a unit with a sulking shell, a firmware that needs
        # another shape and one that needs another program should get all
        # three, not one at the cost of the others.
        # One attempt more than the shapes and the downloads need, for a unit
        # that keeps its switch file somewhere else: it cannot say so until a
        # payload has been written and nothing has come back.
        paths_left = 1
        # And the places a firmware has been found keeping that file, for a
        # unit that will not name its own. Two generations, two paths, and
        # nothing off the unit can tell which this is - so when nothing of
        # ours runs, the other one is worth an attempt before a person is
        # asked to find out and pass `--flag-path`.
        others = [p for p in control.FLAG_PATHS if p != self.flag_path]
        for attempt in range(1, attempts + len(control.SHAPE_ORDER)
                             + len(fetches) + len(others) + 1):
            try:
                return self._root_once(ctl, shape=shape)
            except JobError as e:
                # Only the failure another shape could fix: the payload was
                # stored and nothing ever came back. Everything else - a
                # payload that did not stay, an agent running as the wrong
                # user, a refused key - means something a different way into
                # the browser will not mend, and retrying it costs three times
                # the run for the same answer.
                if not NO_AGENT.search(str(e)):
                    raise
                # The unit may have said which of the silences this was, and
                # the two it can name need opposite things. A shell that ran
                # and could not download wants another program, not another
                # shape - every shape runs the same script.
                # A unit that keeps its switch file somewhere else could not
                # say so until now: the payload named a path that is not
                # there, so its shell was handed a missing script and
                # nothing in it ran. Arm again with the path it gave.
                if self.hint == "path" and paths_left:
                    paths_left -= 1
                    log.warn("arming again with %s, which is where this unit "
                             "says it keeps that file" % self.flag_path)
                    self.st.set(payload_set=False)
                    continue
                if self.hint == "browser":
                    # Its browser cannot start a renderer at all, so there is
                    # nothing for any shape or any download to run in.
                    raise
                if self.hint == "fetch" and fetches:
                    self.fetch_override = fetches.pop(0)
                    log.warn("its shell ran and could not download, so the way "
                             "into the browser is right; trying the %s way of "
                             "downloading instead"
                             % self.fetch_override)
                    self.st.set(payload_set=False)
                    continue
                # An agent that was downloaded and died is the same on every
                # shape and with every download, and each further attempt costs
                # four minutes for the same answer. So is an interpreter this
                # tool sent that would not run: every shape runs the same
                # script, and the script is what stopped.
                if self.hint in ("fetch", "agent", "browser", "python"):
                    raise
                # Nothing of ours ran at all and the unit would not say where
                # it keeps the switch file. The payload names that path, and a
                # payload naming a file the firmware does not have runs
                # nothing - so the other known path is the cheapest thing
                # left to try, and it needs nothing from the unit.
                if self.hint in (None, "children") and others:
                    known = control.flag_path_for_wae(self.st.get("wae"))
                    if known and known == self.flag_path:
                        # That walk is for a firmware nobody has seen. This
                        # unit has named its own web engine, and which file
                        # each generation's wal-e reads was taken out of the
                        # binaries - so arming the other one would be
                        # replacing an answer with a guess.
                        log.info("this unit's web engine is %s, which reads %s "
                                 "- the path is right, so the silence is "
                                 "something else" % (self.st.get("wae"), known))
                        others = []
                    nxt = others.pop(0) if others else self.flag_path
                    while others and nxt == self.flag_path:
                        nxt = others.pop(0)
                    if nxt != self.flag_path:
                        self.flag_found = nxt
                        self.st.set(flag_path=nxt, payload_set=False)
                        log.warn("nothing of ours ran and this unit would not "
                                 "say where it keeps the browser's switch "
                                 "file; arming %s instead, which is where the "
                                 "other firmware generation keeps it" % nxt)
                        self.hint = None
                        continue
                if not shapes:
                    raise
                shape = shapes.pop(0)
                log.warn("nothing came back from the hub with that way into "
                         "its browser; trying the %s one, which some firmware "
                         "needs" % shape)
                self.st.set(payload_set=False)
                continue
            except cli.CliError as e:
                last = e
                log.warn("the CLI would not cooperate: %s" % str(e)[:140])
                if attempt >= attempts:
                    break
                if not dapi.reachable(self.host):
                    # Not a verdict yet: core_services comes up long after
                    # tcp/22 does, so one refused connect means little. This is
                    # the only way to clear a wedged shell without somebody
                    # walking over to the unit, so it is worth waiting for.
                    log.step("the control channel is not answering yet - waiting for it, "
                             "because restarting the unit is the only way to clear this")
                    if not dapi.wait_reachable(
                            self.host, timeout=self.CHANNEL_WAIT,
                            on_wait=lambda left: log.info(
                                "still no control channel (%ds left before giving up)"
                                % left)):
                        log.fail("the control channel never came up, so nothing here can "
                                 "restart the unit")
                        log.warn("pull its power for ten seconds, plug it back in, and "
                                 "run this again. Nothing has been written to the unit, "
                                 "so there is nothing half-done to undo.")
                        break
                    log.ok("the control channel is up now")
                if self.unsafe:
                    log.warn("this unit has a write half done, so it must not "
                             "be restarted to clear its shell - sitting out "
                             "epsh's own hold instead")
                    self.restart_works = False
                    continue
                log.step("restarting the unit over its control channel to clear its "
                         "shell, then trying again (attempt %d of %d)"
                         % (attempt + 1, attempts))
                # Through `_restart`, which checks the unit really goes
                # down: the control channel can accept `rebootDevice` and do
                # nothing, and this is the one place where believing it costs
                # the whole run - it is the cure for a wedged shell, and a
                # cure that did not happen leaves three 420 s waits and a
                # message saying the unit was restarted.
                if not self._restart(ctl):
                    self.restart_works = False
                    if getattr(self, "_sat_out_hold", False):
                        # Already given epsh its full hold once with no
                        # restart available. A third ladder is eleven more
                        # minutes for the same answer.
                        log.fail("this unit's shell is still not serving after "
                                 "sitting out epsh's own hold, and the unit "
                                 "will not restart on request either.")
                        log.warn("pull its power for ten seconds and plug it "
                                 "back in, then run this again. Nothing has "
                                 "been written to the unit.")
                        break
                    self._sat_out_hold = True
                    log.warn("the unit would not restart, so the one quick cure "
                             "for a held shell slot is not available here - "
                             "sitting out epsh's own hold instead, which is "
                             "about three minutes a slot")
                    continue
                if not self._back_up():
                    log.warn("it did not come back on tcp/22 in time")
                self._wait_until_ready()
                self.st.set(cli_closed_at=None)
        raise last

    # How long to wait for an answer when asking whether an agent is there at
    # all. An idle agent backs its polling off to ten seconds, so an answer
    # takes twelve at the very worst. The 45 s this was spent in silence on
    # every run that found no agent - which is every run that starts cold -
    # twice over, because the walk asks again after a payload is set.
    PROBE_WAIT = 16

    # How long to wait for the control channel when the shell has wedged. It is
    # the only remote way to restart a unit, and core_services can take minutes.
    CHANNEL_WAIT = 180
    AFTER_REBOOT = 45
    # How long to give the GUI to pick up a freshly set switch before restarting
    # the unit instead.
    #
    # Measured on 2026-12-05 over three runs: with this at 150 s, **not one
    # agent fetch arrived during the whole wait**, and a burst arrived 2.6 s
    # after the restart was asked for - every time, to within half a second. So
    # on this firmware `set-cmdline-switch` does not restart the GUI, whatever
    # it reports, and the restart is what runs the payload. The wait was 150 s
    # of dead time on every run.
    #
    # Not dropped to nothing, because a unit whose GUI does restart itself
    # deserves the chance to save a reboot, and the original note said "within a
    # minute or it is not going to". A wrong guess here costs one reboot and
    # nothing else: nothing has been written to the flash yet.
    PAYLOAD_WAIT = 60
    # How long to wait when tcp/9222 says the browser already restarted with
    # our switch. Measured on a slow unit: the renderer arrived 81 s after the
    # switch was set, and a 60 s wait restarted the unit seconds before it.
    CDP_PATIENCE = 240
    # How long to wait for the two CLI commands that matter. Both are
    # answered at once on a unit that is keeping up, and K0005169 took over
    # 30 s to answer the first and over 45 s to answer a plain `system
    # netstat` - a window that runs out does not lose the command, it leaves
    # its answer to arrive in the middle of the next one.
    SET_WAIT = 75
    READ_WAIT = 60

    # How long the hub has to have been up before epsh will serve a session.
    # tcp/22 answers long before that - dropbear is up in seconds while the GUI
    # that epsh belongs to is still starting - so waiting on the port is what
    # made a fresh reboot look like it still had its slots full. The uptime is
    # readable over the control channel for nothing, which beats guessing.
    #
    # Measured on K0008009 on 2026-12-09, which nobody had done: tcp/22
    # answered 46 s after the restart was asked for, and epsh gave a prompt in
    # 1.3 s at 48 s of uptime and 1.1 s at 75 s. This was 120, which cost a
    # cold run up to 72 s of silence - 70 s of K0005169's 11:58 run. 60 keeps
    # a little margin, and being early costs one session attempt rather than
    # the run: the quick ladder tries again 20 s later.
    READY_UPTIME = 60

    # How long a control channel that is actively refusing gets before the
    # run stops waiting for it. Long enough to cover core_services coming up
    # after a reboot of our own, short enough not to cost a run five minutes.
    REFUSED_GRACE = 45

    def _wait_until_ready(self, limit=300):
        """Wait until the unit has been up long enough to serve a shell.

        The channel is not listening in the first seconds after a reboot
        either, so this keeps asking rather than deciding on one refusal and
        falling back to a guess.
        """
        start = time.time()
        refused = 0
        # One channel for the whole wait. The hub sends its entire object
        # model - 398 objects on WAE 67 - down every new connection and logs
        # six lines about it, and this used to open one every five seconds.
        chan = dapi.Session(self.host, timeout=6.0)
        try:
            return self._poll_until_ready(chan, start, limit, refused)
        finally:
            chan.close()

    def _poll_until_ready(self, chan, start, limit, refused):
        while time.time() - start < limit:
            up = None
            try:
                up = int(chan.value("Device.SystemResource.SystemUptime"))
            except Exception as e:
                up = None
                # "refused" is the host saying it is up and this service is
                # not running - a different thing from a unit that has not
                # finished booting, which does not answer at all.
                if "refused" in str(e).lower() or "10061" in str(e):
                    refused += 1
                else:
                    refused = 0
            if (refused >= 3 and time.time() - start >= self.REFUSED_GRACE
                    and identify.tcp_open(self.host, 22, 2.0)):
                log.info("the control channel is refusing rather than timing "
                         "out, and tcp/22 is open - so this unit is up and "
                         "core_services is simply not serving it. Going "
                         "straight to the shell instead of waiting %ds."
                         % limit)
                return False
            if up is not None and up >= self.READY_UPTIME:
                log.info("the hub has been up %ds, which is long enough to take a "
                         "shell session" % up)
                return True
            if up is not None:
                # Worked out from here rather than asked again. The hub
                # builds its object model when a connection opens and pushes
                # changes as messages this client skips, so asking the SAME
                # channel again answers with the number it had at the start -
                # for ever, including after a fresh INIT on that socket. A new
                # connection does see the current value, which advances with
                # the clock in 15 s steps (measured on K0008009 on 2026-12-09
                # across two boots: 1065, 1080, 1215, 1275, 1305, 1320, and 0
                # then 75 inside one run), so one read says how long is left.
                #
                # The one exception is not worth coding around: on a
                # core_services that was restarted outside a boot it froze at
                # the value it read when that instance started - 3794 for 38
                # minutes, with `device.updateBootTime` refusing to move it -
                # and this wait is then skipped. That costs one session
                # attempt, which the ladder retries. Everything else about
                # such an instance is worse (see `_restart`), and nothing a
                # run does puts a unit into that state.
                left = min(self.READY_UPTIME - up, limit - (time.time() - start))
                if left > 0:
                    log.info("the hub has been up %ds; waiting %ds more before "
                             "asking it for a shell" % (up, left))
                    time.sleep(left + 1)
                return True
            time.sleep(5)
        log.info("no control channel answered, so falling back to a fixed wait")
        time.sleep(self.AFTER_REBOOT)
        return False


    def _login(self, quick=None):
        """A logged-in CLI session, setting the password ourselves if we must.

        A unit whose fleet changed `Authentication.Local.Admin` used to be a
        dead end needing a DHCP server, a DNS server, a fake provisioning
        service and somebody to power-cycle the box so it would ask. That
        parameter is writable by anyone who can reach the unit (1s), so the
        answer is one call - but it is one-way, because the hub stores the
        password encrypted with its own device key and the old plaintext cannot
        be read back. So it is only done when nothing else worked, and it is
        said out loud.
        """
        # When the unit can be restarted over its control channel there is no
        # point sitting out epsh's three minute hold: a restart clears every slot
        # in under a minute and is the cure anyway. So fail fast and let
        # phase_root restart it. Without the channel, the long ladder is all
        # there is.
        if quick is None:
            # The short ladder exists because "restart the unit" is quicker
            # and is the actual cure. That holds on a healthy unit, where the
            # restart works; it does not on one whose core_services has been
            # restarted outside a boot, where `rebootDevice` is accepted and
            # ignored (see `_restart`). Two tries 20 s apart is then giving up
            # on the one thing left, so the full ladder comes back as soon as
            # a restart has been seen not to work.
            quick = (dapi.reachable(self.host)
                     and getattr(self, "restart_works", None) is not False)
        tries, ladder = (2, (20, 30)) if quick else (None, None)
        if quick:
            log.debug("the control channel is there, so the shell gets two quick tries "
                      "before the unit is simply restarted")
        try:
            return cli.login(self.host, self.passwords(), attempts=tries, backoff=ladder)
        except cli.NoPrompt:
            raise                      # a session problem, not a password problem
        except cli.CliError as e:
            if "none of the" not in str(e):
                raise
            log.warn("none of the %d passwords we know were accepted"
                     % len(self.passwords()))
        if not dapi.reachable(self.host):
            self.fail("this unit's CLI password is not one we know and its control "
                      "channel is not reachable, so there is no way in. Give the "
                      "fleet's password, or factory reset the unit: %s."
                      % cli.TAP_R)
        new = cli.DEFAULT_PASSWORDS[0]
        log.warn("setting this unit's CLI password to %s over its own control channel, "
                 "which needs no credentials. This cannot be undone: the hub keeps it "
                 "encrypted with its own key, so the one it had cannot be read back."
                 % new)
        with dapi.Dapi(self.host) as d:
            d.set_cli_password(new)
        self.st.set(password_was_set=new)
        time.sleep(3)
        log.ok("password set; logging in with it")
        return cli.login(self.host, [new], attempts=tries, backoff=ladder)

    # ---- what still needs doing, asked of the unit rather than remembered --
    def _devtools_on(self):
        """Is developer mode on? None when nothing can tell us.

        Read over the control channel, which costs nothing and cannot be
        confused by a shell session that has died mid-command.
        """
        if not dapi.reachable(self.host):
            return None
        try:
            with dapi.Dapi(self.host) as d:
                v = d.value("Device.PowerUser.DevToolsEnabled")
        except dapi.DapiError as e:
            log.debug("could not read developer mode: %s" % e)
            return None
        if v is None:
            return None
        return str(v).lower() == "true"

    def _ensure_serial(self):
        """The serial, which the power user key is computed from."""
        if self.st.get("serial_id"):
            return self.st["serial_id"]
        if dapi.reachable(self.host):
            try:
                with dapi.Dapi(self.host) as d:
                    told = d.info()
                sid = identify.serial_id(told.get("serial"))
                if sid:
                    self.st.set(serial=told["serial"], serial_id=sid,
                                software=told.get("software"))
                    return sid
            except dapi.DapiError:
                pass
        with self._session() as sess:
            serial = sess.show("Device.SerialNumber")
        sid = identify.serial_id(serial)
        if not sid:
            self.fail("could not get a serial from this unit, so the power user key "
                      "cannot be worked out")
        self.st.set(serial=serial, serial_id=sid)
        return sid

    def _session(self, quick=None):
        session, password = self._login(quick=quick)
        session.on_close = lambda: self.st.set(cli_closed_at=time.time())
        self.st.set(cli_password=password)
        return session

    def _cli_grant_devtools(self):
        """Offer the power user key and turn developer mode on.

        Both commands restart the hub's GUI, which ends the shell session, so
        neither reply is waited for and neither is trusted. Whether it worked is
        read afterwards over the control channel - and if developer mode is on,
        the key was accepted, because nothing else turns it on.
        """
        sid = self._ensure_serial()
        key = pukey.fmt(pukey.build(sid)[0]).upper()
        self.st.set(pukey=key)
        log.info("power user key for serial id %d: %s" % (sid, key))
        self._wait_out_last_session()
        with self._session() as sess:
            log.ok("logged into the CLI")
            out = sess.run("system poweruser key %s" % key, total=60, require=False)
            if "Key is valid" in out:
                log.ok("key accepted%s"
                       % "".join(" (%s)" % ln.strip() for ln in out.splitlines()
                                 if "expire" in ln.lower()))
            elif out.strip():
                log.info("the hub said: %s" % out.strip().replace("\n", " | ")[:160])
            else:
                log.info("no reply, which is what a GUI restart looks like")
            log.info("turning developer mode on")
            sess.run("system poweruser devtools enable", total=40, require=False)

    def _store_switch(self, ctl, sess, pay):
        """Write the payload into the switch file and check what was stored.

        Everything here is on an open session, and the read-back is also what
        makes the launcher run it: measured twice, with the wait set to 150 s
        and to 60 s, the agent's first fetch landed 3.3 s and 5.7 s after this
        command - following the command, not the switch being set and not the
        restart.
        """
        self._progress_was = ctl_progress(ctl)
        out = sess.run("devtools set-cmdline-switch %s" % cli.quote_arg(pay),
                       total=self.SET_WAIT, require=False)
        if out.strip():
            log.debug("set-cmdline-switch said: %s" % out.strip()[:200])
        self.st.set(payload_set=True)
        self.asked_for_an_agent = False
        stored = None
        try:
            stored = _switch_value(sess.run("devtools show-cmdline-switch",
                                            total=self.READ_WAIT,
                                            require=False))
        except cli.CliError as e:
            log.debug("could not read the switch back: %s" % e)
        if stored is None:
            # Worth a second session rather than a shrug: on one unit this
            # read failed every single run, and nothing else says whether
            # the hub stored what it was given.
            log.info("could not read the payload back; trying once more on a "
                     "fresh session")
            stored = self._read_switch_again()
            if stored is None:
                log.warn("still could not read the payload back, so carrying "
                         "on without knowing whether it was stored whole")
        verdict = readback_verdict(pay, stored)
        if verdict == "whole":
            log.ok("the payload read back whole (%d characters)" % len(stored))
        elif verdict == "shown":
            log.ok("the payload read back as far as this command shows (%d of "
                   "%d characters; it does not display the rest)"
                   % (len(stored), len(pay)))
        elif verdict == "short":
            # A session one reply behind hands back the previous command's
            # output, which reads exactly like a truncated file - measured
            # on K0005169, whose CLI took over 30 s to answer. So this is
            # read again on a session that has sent nothing yet before a
            # run is stopped over it.
            again = self._read_switch_again()
            if readback_verdict(pay, again) in ("whole", "shown"):
                log.ok("it reads back whole on a fresh session (%d "
                       "characters), so the first read was the session "
                       "being behind rather than the file" % len(again))
            else:
                self.fail(
                    "the hub kept only %d of the payload's %d characters "
                    "and dropped the rest, which removes the part that "
                    "hands the process back to the GUI. Nothing has been "
                    "written to the unit." % (len(stored), len(pay)))
        elif verdict == "empty":
            log.warn("the hub says it has no command-line switch set at all, "
                     "right after being given one. Carrying on, because the "
                     "unit itself is the only thing that can settle it")
        elif verdict == "other":
            # One more read on a fresh session before giving up on the
            # run. A slow unit's CLI hands back the previous command's
            # output - `system netstat -> h5bcb32` on K0005169 - and that
            # reads exactly like a hub that stored the wrong thing, while
            # the file itself is fine. A second session cannot be one
            # reply behind, because it has sent nothing yet.
            log.warn("the hub read back something that is not the payload; "
                     "reading it again on a fresh session before giving up")
            again = self._read_switch_again()
            if readback_verdict(pay, again) in ("whole", "shown"):
                log.ok("it reads back right on a fresh session (%d "
                       "characters), so the first read was the session "
                       "being behind rather than the file" % len(again))
            else:
                log.fail("the hub stored something other than the payload")
                log.fail("  wanted: %s" % pay)
                log.fail("  stored: %s" % stored)
                if again is not None and again != stored:
                    log.fail("  and on a second read: %s" % again)
                self.fail("not going on")
        return verdict

    def _early_look(self, ctl, since):
        """(what the browser is doing, a switch file this unit names instead).

        Asked while the CLI session is still open, because the one silence
        another write can mend - a payload pointing its shell at a file this
        firmware does not have - was being found after the session closed, and
        writing again then cost the hold epsh puts on a slot it has used:
        about 90 s, measured, for a write already paid for.

        Everything here is read over the browser's own debugging port: no
        root, nothing executed, nothing changed on the unit.
        """
        where = self._browser_took_it(ctl, since)
        if where != "live" or self._landed(ctl, since):
            return where, None
        if ctl.wait_hello(timeout=self.QUIET_BEFORE_ASKING, since=since,
                          hint_after=self.QUIET_BEFORE_ASKING + 1):
            return "ran", None
        if ctl.gave_up or self._ran_since(ctl):
            return where, None
        # Kept for the waiting machine, which asks the same question once the
        # session has closed: on a wrong path the browser has no page to read
        # a file with, and asking twice is four identical refusals in the log
        # for one answer.
        self._launcher_said = self._path_from_launcher(ctl)
        return where, self._launcher_said[0]

    def _cli_set_payload(self, ctl, pay, shape="renderer"):
        """Set the one thing only the CLI can set, then wait for root."""
        since = time.time()
        self._wait_out_last_session()
        # What is behind the debugging port before anything is written. A run
        # given up half way leaves the browser holding that port with an
        # earlier command line on it, and from off the unit that answers
        # exactly like the one that has just read this run's file.
        self._browser_was = control.browser_id(self.host, CDP_PORT)
        if self._browser_was:
            log.debug("a browser already answers tcp/%d, so only a different "
                      "one proves this run's switch was read" % CDP_PORT)
        where = None
        looked = False
        self._launcher_said = None
        with self._session() as sess:
            log.ok("logged into the CLI")
            for round_no in (1, 2):
                self._store_switch(ctl, sess, pay)
                if round_no > 1:
                    # Nothing is going to make the browser read this one by
                    # itself: the launcher restarts it when the CLI is logged
                    # into, and that happened before the first write. So it
                    # is asked, which costs one call and saves the whole
                    # browser wait twice over.
                    self._restart_browser(self._browser_was)
                where, named = self._early_look(ctl, since)
                looked = True
                if not named or round_no == 2:
                    break
                was = self.flag_path
                self.flag_found = named
                self.st.set(flag_path=named)
                log.warn("the payload told its shell to run %s, and this unit "
                         "keeps that file at %s - so writing it again with "
                         "that path, on the session already open" % (was, named))
                ctl.forget_marks()
                self._browser_was = control.browser_id(self.host, CDP_PORT)
                since = time.time()
                pay = ctl.payload(cdp_port=0 if self.opt.no_cdp else CDP_PORT,
                                  gui=GUI_BINARY, shape=shape, flag_path=named,
                                  fetch=self.fetch)
                self.last_payload = pay
                where, looked = None, False

        # The session is closed here on purpose. epsh keeps a slot for about
        # three minutes after one is used and allows only a few at once, and
        # everything below is a wait or a read over the browser's own port -
        # so holding a session through a four minute wait buys nothing and
        # makes the next session harder to get. A session that was still open
        # while the hub restarted its GUI has been seen to hold a slot until
        # the unit was power-cycled.
        facts = self._await_root(ctl, since, where=where, looked=looked)
        if not facts:
            why = self._why_no_agent(ctl)
            if (self.hint in ("shape", "children")
                    or not ctl.reached_us()):
                # Nothing of ours ran, so the payload is no use to a later run
                # and this firmware's browser may not survive it: one unit was
                # left unable to render anything with a payload its launcher
                # choked on. Take it away rather than leave it armed.
                self._disarm()
            self.fail(why)
        if facts.get("uid") != 0:
            self.fail("the agent is running as uid %s, not root" % facts.get("uid"))
        if not self.opt.keep_payload:
            # The agent has detached, so it outlives the payload that started it.
            # Taking the payload away now means the hub can only spawn a root
            # shell from its browser for these few seconds, and it also orphans
            # the agent so it survives the long reads that follow.
            log.ok("root landed; taking the payload away again")
            self.clear_payload(ctl)
            if ctl.alive():
                log.ok("payload gone, and the agent is still up without it")
            else:
                self.fail("clearing the payload took the agent with it; run again with "
                          "keep_payload")
        self.st.set(facts=facts, agent_pid=facts.get("pid"),
                    agent_starts=facts.get("starts"), payload_shape=shape)
        self.st.done("root")
        return facts

    # How long the browser gets to come back after the CLI session stopped
    # it. Logging in makes the launcher stop wal-e; the one that starts is
    # what reads the file this run has just written, and its debugging port
    # answering is the proof it did. Measured on K0008009: 3 to 9 s, and on
    # K0005169 the new browser came up 3.5 s after the login - half a second
    # after the switch was written, which is the race this exists to win.
    BROWSER_WAIT = 90
    # How long a live browser gets to run the payload before anything is read
    # off it. The GPU process starts at once and a renderer within seconds, so
    # silence past this is a payload that is not going to run as it stands.
    QUIET_BEFORE_ASKING = 30

    def _ran_since(self, ctl, unknown=False):
        """Has anything of ours run since the payload was last written?

        The counters are kept for the whole run - they are what answers the
        firewall question - so a second attempt was reading the first one's
        fetches as its own and skipping the one thing that mends it. A run
        starts with the snapshot at nothing-has-happened, which is true, and
        `unknown` is only for a caller reached without one.
        """
        was = getattr(self, "_progress_was", None)
        if was is None:
            return unknown
        return ctl_progress(ctl) != was

    def _browser_took_it(self, ctl, since, limit=None, stale=False):
        """Wait until a browser that was not there before answers the port.

        That port is in the payload and nothing else on the unit opens it, so
        a *new* browser answering there is the browser saying it read the
        switch file. The one that was already there says nothing: it is
        running an earlier command line, and on K0005169 it was there at the
        start of two runs, answering `/json/new` with an HTTP 500.

        Returns "ran" when something of ours has already run (better news
        still), "live", or None.
        """
        limit = self.BROWSER_WAIT if limit is None else limit
        was = None if stale else getattr(self, "_browser_was", None)
        start = time.time()
        said = False
        held = 0
        while time.time() - start < limit:
            if self._landed(ctl, since) or self._ran_since(ctl):
                return "ran"
            which = control.browser_id(self.host, CDP_PORT)
            if which and which != was:
                log.ok("the hub's browser is running our command line (tcp/%d "
                       "answers as a browser that was not there before), so "
                       "the switch has taken effect" % CDP_PORT)
                return "live"
            if which:
                held += 3
                if held == 21:
                    log.info("the browser on tcp/%d is the one that was already "
                             "there, so it has an earlier command line - "
                             "waiting for the launcher to replace it" % CDP_PORT)
            if not said and time.time() - start > 20:
                said = True
                log.info("waiting for its browser to come back with the switch "
                         "- logging into the CLI stops it, and the one that "
                         "starts is what reads the file")
            time.sleep(3)
        return None

    def _note_path_proven(self):
        """Record that the switch file at this path has run something.

        Once a payload at a path has landed root on a unit, every later
        silence in the same run is something other than a wrong path - and
        the conclusion that blames the path is the one that ends a run.
        """
        self.path_proven = self.flag_path

    def _landed(self, ctl, since):
        return bool(ctl.hello_at and ctl.hello_at > since)

    def _path_from_launcher(self, ctl):
        """(the path this unit's launcher names, whether anything was read).

        Read through the debugging port the payload itself just opened, so it
        needs no root and runs nothing. Asked here rather than after the
        silence because a payload pointed at a file this firmware does not
        have is indistinguishable from every other silence, and waiting that
        out costs a four minute wait and a reboot before anything is learnt -
        which is exactly what K0005169 cost, twice, on 2026-12-08.
        """
        paths = ["/etc/init.d/vh-gui", "/usr/bin/vh-x-session"]

        def try_read():
            try:
                return peek.read_now(self.host, paths) or {}
            except Exception as e:
                log.debug("could not read the launcher script: %s" % e)
                return {}

        got = try_read()
        if not got.get(paths[0]) and ctl.page_please(self.host, CDP_PORT):
            # It had no page to read a file with, and the browser made one.
            # A browser that cannot even do that is one whose children are
            # all dying, which the caller reads as the answer it is.
            got = try_read()
        read_any = any(v for v in got.values())
        named = peek.switch_file_from_script(got.get(paths[0]) or "")
        if not named:
            log.debug("its launcher script did not name a switch file")
            return None, read_any
        peek.remember(self.host, named)
        if named == self.flag_path:
            log.ok("its own launcher names the switch file %s, which is where "
                   "the payload is" % named)
            self.st.set(flag_path=named)
            return None, read_any
        return named, read_any

    def _restart_browser(self, stale=None):
        """Start the hub's browser again, which is what re-reads the switch file.

        One call over the unit's own control channel: no shell session, no
        reboot. It is the whole of what a reboot does for a payload and none
        of what it costs - and the race it mends is real, measured on
        K0005169, where the launcher started the new browser 3.5 s after the
        CLI login and the switch was written 3.2 s in. Half a second the other
        way and that browser reads the file as it was.

        Only ever asked for when no browser worth having answers the
        debugging port: on WAE 67 a restart asked for while one is coming up
        leaves two of them fighting over that port, and the live one then has
        none. `stale` is the browser that was there before the switch was
        written, if one was: that one is running an earlier command line, and
        replacing it is the whole point.
        """
        now = control.browser_id(self.host, CDP_PORT)
        if now and (stale is None or now != stale):
            log.debug("a browser that was not there before already answers, so "
                      "it is left alone")
            return False
        if not dapi.reachable(self.host, timeout=3.0):
            log.debug("no control channel, so the browser cannot be restarted")
            return False
        try:
            with dapi.Dapi(self.host, timeout=15.0) as d:
                d.call("appManager", "restartWale")
        except Exception as e:
            log.debug("appManager.restartWale: %s" % e)
            return False
        log.info("asked the hub to start its browser again, which re-reads the "
                 "switch file")
        return True

    def _await_root(self, ctl, since, where=None, looked=False, rebooted=False):
        """Wait for the payload to land root, mending what can be mended.

        Four things can be wrong once the payload is stored, and each has its
        own cure, so this asks rather than waits:

          the browser has not come back yet       wait for its debugging port
          it came back without our switch         start it again, once
          it has the switch and runs nothing      the file may not be where we
                                                  wrote it, which the unit's
                                                  own launcher script says
          it ran and said why it stopped          stop waiting, say so

        The unit is only restarted when nothing of ours has ever run and a
        browser restart has already been tried - and a restart is not the end
        of this either. On K0005169 a reboot with the payload stored ran
        nothing at all, and the run then waited 390 s on a unit that had
        already said everything it was going to, so the whole of this runs
        again once it is back.
        """
        if where is None:
            where = self._browser_took_it(ctl, since)
            if where is None:
                log.warn("its browser has not come back with our switch, so either "
                         "the launcher restarted it before the file was written or "
                         "it did not read the file")
                if self._restart_browser(getattr(self, "_browser_was", None)):
                    where = self._browser_took_it(ctl, since)
        if self._landed(ctl, since):
            return ctl.facts
        if where == "live":
            # A live browser with our port open and nothing run yet is the one
            # state where reading the unit's own files is both possible and
            # worth the ten seconds.
            if not looked:
                facts = ctl.wait_hello(timeout=self.QUIET_BEFORE_ASKING,
                                       since=since,
                                       hint_after=self.QUIET_BEFORE_ASKING + 1)
                if facts:
                    return facts
            if not ctl.gave_up and not self._ran_since(ctl):
                if looked and getattr(self, "_launcher_said", None) is not None:
                    named, read_any = self._launcher_said
                else:
                    named, read_any = self._path_from_launcher(ctl)
                if (getattr(self, "path_proven", None) == self.flag_path
                        and not named):
                    # This path has already landed root on this unit in this
                    # run, so it is not the wrong path and the browser having
                    # no page says nothing about the switch file. On a unit
                    # whose app never draws - K0005169 has no app at all -
                    # "no page" is the baseline, not a symptom, and this
                    # conclusion fired there after the mid-run reboot and
                    # blamed a path that had already worked.
                    log.info("its browser has no page, which on this unit is "
                             "how it always looks: %s has already landed root "
                             "here in this run, so the switch file is where it "
                             "belongs" % self.flag_path)
                elif not named and not read_any and not control.has_page(
                        self.host, CDP_PORT):
                    # The switch reached the browser - it opened the port we
                    # asked for - and the browser has no page and could not
                    # read a file for us, so every child it starts is dying.
                    # A payload naming a switch file this firmware does not
                    # have does exactly that, and so does one this firmware
                    # mangles. Either way nothing more will happen here.
                    self.say_browser_argv(self.last_payload)
                    log.warn("its browser took our debugging port and has no "
                             "page at all, so every child it starts is dying "
                             "- which is what a payload naming a file this "
                             "firmware does not have looks like from here")
                    self.hint = "children"
                    self.fail(
                        "the hub's browser took the command line and cannot "
                        "start a single child through it, so nothing in the "
                        "payload ran and it never checked in.")
                if named:
                    was = self.flag_path
                    self.flag_found = named
                    self.st.set(flag_path=named)
                    log.warn("the payload told its shell to run %s, and this "
                             "unit keeps that file at %s - so the shell was "
                             "handed a path that is not there" % (was, named))
                    self.hint = "path"
                    self.fail(
                        "the payload was pointing its shell at a file this unit "
                        "does not have, so nothing in it ran and it never "
                        "checked in. The unit has named its own switch file and "
                        "this run arms again with it.")
        first = min(self.opt.wait, self.CDP_PATIENCE if where
                    else self.PAYLOAD_WAIT)
        log.info("waiting %ds for the hub to run it" % first)
        facts = ctl.wait_hello(timeout=first, since=since)
        if facts:
            return facts
        if ctl.gave_up:
            return None
        # A browser with no page draws nothing, and on a unit whose setup was
        # never completed it never will by itself. Done here rather than
        # before the wait: it changes three of the unit's settings and may
        # restart its browser, and a run that never needed it should not pay
        # that - which is every run on a unit whose GPU process takes the
        # payload.
        if not self._ran_since(ctl) and not control.has_page(self.host, CDP_PORT):
            self._make_it_draw(ctl)
            facts = ctl.wait_hello(timeout=self.PAYLOAD_WAIT, since=since)
            if facts:
                return facts
        # One more look before doing anything drastic. An agent that arrived
        # while we were deciding to give up is a real agent, and restarting
        # the unit on top of it throws away root we already had - which is
        # exactly what happened on 2026-12-05, four seconds too late.
        facts = ctl.wait_hello(timeout=15, since=since)
        if facts:
            return facts
        if rebooted:
            log.info("the unit has already been restarted once in this "
                     "attempt, so there is nothing left for another one to do")
            return None
        if ctl.reached_us():
            # The hub has opened a connection to this computer, so the network
            # is not the problem and a reboot would set the same payload going
            # again for the same answer a minute later. What is wanted is the
            # diagnosis, and the walk may have another path or another shape.
            log.info("the hub reached this computer %s, so restarting it would "
                     "only repeat that; reading what it says instead"
                     % _reached_how(ctl))
            return None
        log.info("the payload is stored and nothing on the unit has run it; "
                 "restarting the unit so it starts with it in place")
        if not self._restart():
            return None
        if not self._back_up():
            log.warn("it did not come back on tcp/22 in time")
        # An agent that checked in between asking for the restart and the unit
        # going down is already dead. Seen on 2026-12-05: the GUI ran the
        # payload four seconds after the restart was asked for, and that
        # agent's pid was taken as the live one. Only one that arrives after
        # the unit is back counts.
        since = time.time()
        self._progress_was = ctl_progress(ctl)
        self._browser_was = None
        ctl.forget_marks()
        self._wait_until_ready()
        return self._await_root(ctl, since, rebooted=True)

    def _read_switch_again(self):
        """Read the switch file back on a session that has sent nothing yet.

        The one thing that cannot be a reply behind. A slow unit's CLI hands
        back the previous command's output, which reads exactly like a hub
        that stored the wrong thing or stored half of it.
        """
        try:
            # Bounded on purpose: this is the middle of a run that has
            # another way on - it can restart the unit, and it has another
            # path to arm - so it does not sit out epsh's full ladder, which
            # is 645 s four times over.
            with self._session(quick=True) as sess:
                return _switch_value(sess.run("devtools show-cmdline-switch",
                                              total=self.READ_WAIT,
                                              require=False))
        except (cli.CliError, JobError) as e:
            log.debug("the second read failed too: %s" % e)
            return None

    def _root_once(self, ctl, rounds=3, shape="renderer"):
        """Get root, treating a GUI restart as the normal course of events.

        The order is fixed - the key buys developer mode, developer mode allows
        the switch, the switch lands the agent - but each step is checked against
        the unit rather than against what the last command replied, so a session
        that dies after doing its job costs one reconnect instead of the run.
        """
        self.step("CLI: developer mode and the browser's switch file")
        # The step before this one may well have rebooted the unit, and
        # dropbear answers long before epsh will serve a session. Asking the
        # uptime costs nothing and returns at once on a unit that has been up
        # a while; not asking costs two session attempts.
        self._wait_until_ready()
        if not self.st.get("wae"):
            # Which web engine this is decides where the payload points its
            # shell, and it is asked in the same connection as the serial -
            # which on a unit that has just been powered on is refused.
            # K0005169's control channel was unreachable for the first 20 s
            # of its own log, and a unit identified in that window had the
            # other generation's path armed on it. The wait above has just
            # read the uptime over that channel, so by here it answers.
            self._learn_wae()
        pay = ctl.payload(cdp_port=0 if self.opt.no_cdp else CDP_PORT,
                          gui=GUI_BINARY, shape=shape, flag_path=self.flag_path,
                          fetch=self.fetch)
        self.last_payload = pay
        if shape != control.SHAPE_ORDER[0]:
            log.info("trying the %s way into the browser this time" % shape)
        log.debug("payload: %s" % pay)

        for round_no in range(1, rounds + 1):
            # The payload may still be armed from an earlier step, in which
            # case the agent returns by itself and none of the CLI work is
            # needed. Worth asking after a restart especially, because that
            # is exactly when it comes back.
            if self.st.get("payload_set") and self.usable_agent(ctl):
                log.ok("an agent came back by itself; no shell session needed")
                self._orphan_agent(ctl)
                facts = ctl.call("facts", timeout=45)
                self.st.set(facts=facts, agent_pid=facts.get("pid"),
                            agent_starts=facts.get("starts"))
                self.st.done("root")
                return facts
            on = self._devtools_on()
            if on is True:
                log.ok("developer mode is on")
                self.st.done("cli")
                return self._cli_set_payload(ctl, pay, shape)
            if on is None:
                # nothing can tell us, so do it the old way and find out from
                # the CLI itself
                log.debug("no control channel, so developer mode is taken on trust")
                self._cli_grant_devtools()
                self.st.done("cli")
                return self._cli_set_payload(ctl, pay, shape)
            log.info("developer mode is off%s"
                     % ("" if round_no == 1 else ", still (round %d)" % round_no))
            self._cli_grant_devtools()
            # the GUI is restarting, so give it a moment before asking again
            time.sleep(12)

        self.fail("developer mode would not come on after %d tries. Either the power "
                  "user key was refused, or the hub is not applying it." % rounds)

    # epsh holds a shell session for about three minutes after it was last used
    # and allows only a few at once, so a second run started straight after a
    # first one finds no prompt and spends its whole retry ladder waiting.
    SESSION_HOLD = 185
    SHORT_HOLD = 40

    def _wait_out_last_session(self):
        """Wait for our own previous session to expire, rather than fight it.

        The tool knows when it last closed one, so a predictable wait with a
        reason beats a run that looks stuck while it retries.
        """
        last = self.st.get("cli_closed_at")
        if not last:
            return
        try:
            last = float(last)
        except (TypeError, ValueError):
            return
        left = self.SESSION_HOLD - (time.time() - last)
        if left <= 0:
            return
        # Waiting out the full hold only makes sense when a restart needs a
        # human. With the control channel there, a short wait covers the common
        # case where the slot has nearly expired, and anything worse is cured by
        # restarting the unit rather than by waiting longer.
        if dapi.reachable(self.host):
            left = min(left, self.SHORT_HOLD)
        log.info("waiting %.0fs for this unit's previous shell session to expire" % left)
        time.sleep(left)

    def _orphan_agent(self, ctl):
        """Make sure the agent we found can survive a long job.

        An agent that came back by itself did so because the payload is still
        in the flag file - and while it is there the browser runs it again
        every few seconds, so a new agent starts, finds the slot held and
        stands down. That was never harmless: the holder only touched its
        pidfile between jobs, so a job longer than a minute left a stale
        heartbeat and the newcomer killed the holder for it. Seen on
        2026-12-05 as "a restore wrote and verified through flashrom and then
        lost the agent during the read-back", and blamed on the hub's GUI for
        months. It was this tool's own agents; `agent.keep_beating` is the fix.

        Taking the payload away is still worth it - it stops the churn and the
        browser restarts that come with it - but it is a tidiness, not a
        rescue.
        """
        if self.opt.keep_payload:
            return False
        try:
            armed = control.looks_like_payload(
                ctl.sh("cat %s 2>/dev/null" % self.flag_path, check=False))
        except Exception as e:
            log.debug("could not tell whether the payload is armed: %s" % e)
            return False
        if not armed:
            return False
        log.info("the payload is still in place, so the browser keeps starting "
                 "another agent beside this one; taking it away")
        self.clear_payload(ctl)
        if not ctl.alive():
            self.fail("clearing the payload took the agent with it; run again and it "
                      "will land a fresh one")
        log.ok("the agent is on its own now and can survive a long job")
        return True

    @property
    def flag_path(self):
        """Where this unit keeps the switch file.

        A setting rather than a constant because WAE 72's path is not
        necessarily every firmware's, and naming a path that is not there is
        indistinguishable - from off the unit - from the payload simply not
        running.

        What the unit's own launcher script says beats everything, including
        `--flag-path`: that switch exists for forcing a path when the unit
        will not say, and nobody off the unit knows better than the script
        that reads the file. What the operator passed beats the default, and
        the default is this unit's own web engine version where that names a
        generation we know - which is both of them so far.
        """
        return (getattr(self, "flag_found", None)
                or getattr(self.opt, "flag_path", None)
                or self.st.get("flag_path")
                or control.flag_path_for_wae(self.st.get("wae"))
                or control.FLAG_PATH)

    @property
    def fetch(self):
        """Which download the payload uses. All of them unless told otherwise.

        `fetch_override` is what the walk in `phase_root` sets after the unit
        has said its shell ran and nothing could be downloaded.
        """
        return (getattr(self, "fetch_override", None)
                or getattr(self.opt, "fetch", None) or control.FETCH_ORDER[0])

    def _arm_payload(self, ctl):
        """Put the payload back, through the agent rather than the CLI.

        Writing the flag file is all `devtools set-cmdline-switch` does, and with
        root we can do it directly - so a reboot in the middle of a run does not
        cost a shell session. The payload has no single quotes in it, which is
        what makes the quoting here safe.
        """
        shape = self.st.get("payload_shape") or control.SHAPE_ORDER[0]
        pay = ctl.payload(cdp_port=0 if self.opt.no_cdp else CDP_PORT,
                          gui=GUI_BINARY, shape=shape, flag_path=self.flag_path,
                          fetch=self.fetch)
        # A heredoc, because two of the three shapes are quoted and nothing in
        # a payload may be read as shell on its way to the file.
        ctl.sh("cat > %s <<'DVHPAYLOAD'\n%s\nDVHPAYLOAD"
               % (self.flag_path, pay), check=False)
        back = ctl.sh("cat %s 2>/dev/null" % self.flag_path, check=False).strip()
        if back != pay.strip():
            if control.looks_like_payload(back):
                log.warn("the flag file holds a payload but not the one just "
                         "written (%d characters back, %d written)"
                         % (len(back), len(pay)))
            self.fail("the payload did not stay in %s: %d characters went in "
                      "and %d came back" % (self.flag_path, len(pay), len(back)))
        self.st.set(payload_set=True)
        self.asked_for_an_agent = False
        # A fresh payload is a fresh attempt: what the last one's script said
        # about itself, and what the hub had fetched by then, are not answers
        # to this one.
        ctl.forget_marks()
        self._progress_was = ctl_progress(ctl)
        self._browser_was = None
        log.ok("payload put back so the agent returns after the reboot")
        return True

    # ---- a write that is half done --------------------------------------
    def finish_pending_write(self, ctl):
        """Write back what an earlier run left half written, from the file.

        The first thing a run does after root, and the only thing it does
        until it is done. Both of these used to be told to the operator as
        "run the same command again", and both times the next run read the
        chip, could not make sense of what it found there - a FIT whose block
        is erased, an LZMA volume that is torn - and carried on past it to
        print PROCESS DONE on a unit that would not survive a restart.

        Nothing here parses the chip. The bytes that belong there were written
        to the unit's state folder before the erase.
        """
        if not self.unsafe:
            return True
        log.warn("an earlier run left this unit with a write half done: %s"
                 % self.unsafe)
        self.step("finishing the write an earlier run left")
        blk = self.st.get("pending_block")
        dxe = self.st.get("pending_dxe")
        done = True
        if blk and os.path.exists(blk.get("file", "")):
            done = self._rewrite_region_from(
                ctl, blk["file"], blk["offset"], "ucode_fit") and done
        if dxe and os.path.exists(dxe.get("image", "")):
            with open(dxe["image"], "rb") as f:
                img = f.read()
            done = self._rewrite_span(ctl, img, dxe["lo"], dxe["hi"], "dxe") and done
        if not blk and not dxe:
            log.warn("but nothing was kept that says what belongs there, so "
                     "this run cannot finish it by itself")
            log.info("the unit's own untouched flash is at %s - "
                     "`dolby-liberace restore %s` writes the BIOS region back "
                     "from it, which is what mends this"
                     % (self.st.get("backup"), self.host))
            return False
        if done:
            self.mark_safe()
        return done

    def _rewrite_region_from(self, ctl, path, offset, name):
        """Put one kept block back on the chip and check it is there."""
        with open(path, "rb") as f:
            blob = f.read()
        data, _ = stage.read_flash(ctl, self.st.file("before-resume.bin"),
                                   label="before-resume")
        if bytes(data[offset:offset + len(blob)]) == blob:
            log.ok("%#x already holds the %d bytes that belong there"
                   % (offset, len(blob)))
            return True
        img = bytearray(data)
        img[offset:offset + len(blob)] = blob
        out = stage.write_region(ctl, bytes(img), name, offset,
                                 offset + len(blob) - 1)
        for line in out.strip().splitlines()[-8:]:
            log.info(line)
        back, _ = stage.read_flash(ctl, self.st.file("after-resume.bin"),
                                   label="after-resume")
        if bytes(back[offset:offset + len(blob)]) == blob:
            log.ok("%#x is written back and verified" % offset)
            return True
        log.fail("%#x still does not hold what belongs there" % offset)
        return False

    def _rewrite_span(self, ctl, img, lo, hi, name):
        """Put a kept span of a known-good image back, and verify it."""
        data, _ = stage.read_flash(ctl, self.st.file("before-resume.bin"),
                                   label="before-resume")
        if bytes(data[lo:hi]) == bytes(img[lo:hi]):
            log.ok("%#x-%#x already matches the image that belongs there"
                   % (lo, hi - 1))
            return True
        out = stage.write_region(ctl, img, name, lo, hi - 1)
        for line in out.strip().splitlines()[-10:]:
            log.info(line)
        back, _ = stage.read_flash(ctl, self.st.file("after-resume.bin"),
                                   label="after-resume")
        if bytes(back[lo:hi]) == bytes(img[lo:hi]):
            log.ok("%#x-%#x is written back and verified" % (lo, hi - 1))
            return True
        log.fail("%#x-%#x still does not match" % (lo, hi - 1))
        return False

    def mark_unsafe(self, what, **extra):
        """Record that this unit must not be restarted until a write finishes.

        Three places stop a run with the chip in a state that will not survive
        a reboot - the DXE volume, the block holding the firmware's startup
        table, and the BIOS region part way back - and each tells the operator
        to run the command again. None of them used to write that down, so the
        next run had no idea, and the first thing every run does is get root,
        which restarts the unit as its cure for a sulking shell. The window's
        close box, the catch-all message and `dolby-liberace reboot` all said
        nothing was half done.
        """
        self.st.set(unsafe_to_restart=what, **extra)
        log.warn("DO NOT RESTART THIS UNIT: %s" % what)
        log.info("that is written down, so the next run finishes it before "
                 "anything else and nothing here will restart the unit until "
                 "it has")

    def mark_safe(self):
        """The write verified; the unit is ordinary again."""
        if self.st.get("unsafe_to_restart"):
            self.st.set(unsafe_to_restart=None, pending_block=None)
            log.ok("that write is verified, so this unit is safe to restart "
                   "again")

    @property
    def unsafe(self):
        st = getattr(self, "st", None)
        return st.get("unsafe_to_restart") if st is not None else None

    def refuse_restart(self, why="restart"):
        """True when the unit must not be restarted, with a line saying why."""
        what = self.unsafe
        if not what:
            return False
        log.fail("not asking this unit to %s: %s" % (why, what))
        log.warn("restarting it now is the one thing that would turn a write "
                 "this tool can finish into one it cannot. Run the same "
                 "command again and it writes what is missing first.")
        return True

    def pin_this_boot(self, ctl):
        """Make the next restart come back to what the unit is running now.

        `BootCurrent` is the entry the firmware used for the boot the agent is
        running in, so it is Dolby OS by definition: copying it to `BootNext`
        pins the next boot here whatever is plugged in, and the firmware
        deletes `BootNext` once it has used it, so nothing is left behind.
        Chosen over matching a description because the numbers differ between
        units - K0005169's eMMC entry is Boot0001 and K0008009's is Boot0002.

        Every restart a run makes goes through this, not just the one in the
        middle of an unlock:

          * that one is the first boot of the unit's life with Secure Boot off,
            and K0005169's own BootOrder already carried `UEFI:  USB DISK 3.0
            PMAP` - an entry its firmware had enumerated by itself - which won
            that boot the moment Secure Boot stopped refusing it;
          * a `restore` runs against a unit that is already unlocked, so every
            boot it makes is one a stick can win;
          * and an `unlock` that has finished leaves `BootNext` pointing at
            removable media on purpose. The next thing to restart the unit
            consumes it - and a `restore` started before the operator has
            rebooted is that thing.
        """
        if getattr(self, "nvram_written", False):
            # The one rule this whole area turns on. Writing a UEFI variable
            # now asks the firmware to write NVRAM, and it writes from the copy
            # it took at boot - which this run has just made stale. Measured on
            # K0008009 on 2026-12-09 by a second audit pass: a `restore` that
            # had verified the BIOS region byte for byte, then one `BootNext`,
            # and the firmware erased the whole of the first store and put
            # 124017 bytes of the pre-restore settings back. The unit came up
            # unlocked twenty seconds after being verified stock.
            log.info("not pinning this restart: the NVRAM on the chip has been "
                     "rewritten and the firmware is still serving the copy it "
                     "took at boot, so writing a boot variable now would make "
                     "it put that copy back")
            return False
        from . import bootorder
        try:
            if bootorder.keep_this_os(ctl):
                return True
            bootorder.clear_next(ctl)
            log.warn("could not pin this restart to Dolby OS. If a bootable "
                     "USB stick is attached, take it out now.")
        except Exception as e:
            log.warn("could not pin this restart to Dolby OS (%s). If this unit "
                     "comes up in a USB installer, take the stick out and boot "
                     "it back - this run waits for it and carries on." % e)
        return False

    # How long a unit gets to start going down after it has been asked to.
    # Measured on K0008009: tcp/22 stops answering within a few seconds of a
    # restart that is really happening.
    GOING_DOWN = 40

    def _restart(self, ctl=None):
        """Restart the unit, and make sure it is really restarting.

        The control channel needs no shell and no agent, so it works on a unit
        that has stopped answering both - but **it can accept the call and do
        nothing**. On a healthy K0008009 `rebootDevice` works and the unit is
        down in 8 s; on one whose core_services had been killed and left to
        respawn, the invoke was answered with an ordinary empty response and
        the unit stayed up, and so was `restartProcess` (both measured
        2026-12-09, the second case by this tool's own fault injection). The
        run then logged "restart asked for over the control channel", waited
        420 s for a unit that was never going anywhere, and did it twice more.

        Which of the two it is cannot be told from the reply, so it is not
        guessed at: the restart is watched rather than announced.

        So the restart is checked rather than announced, and every route is
        tried until one of them actually takes the unit down.
        """
        if self.refuse_restart():
            return False
        self.asked_for_an_agent = False
        asked = False
        self.restart_works = None
        if dapi.reachable(self.host):
            try:
                with dapi.Dapi(self.host) as d:
                    d.reboot()
                log.info("restart asked for over the control channel")
                asked = True
            except dapi.DapiError as e:
                log.warn("the control channel would not restart it (%s)" % e)
        if asked:
            if wait_until_down(self.host, timeout=self.GOING_DOWN, quiet=True):
                log.ok("the unit is restarting")
                self.restart_works = True
                return True
            self.restart_works = False
            log.warn("the control channel took the restart and the unit is "
                     "still answering tcp/22 %ds later, so that call did "
                     "nothing" % self.GOING_DOWN)
        # Only where there is an agent to ask. `_restart` is called before
        # root as well as after it - clearing a wedged shell is the whole
        # reason - and asking a control server nobody is polling spends the
        # whole job timeout and then raises TimeoutError out of a path whose
        # caller is handling CliError.
        if ctl is not None and getattr(ctl, "facts", None):
            try:
                ctl.sh("(sleep 2; /sbin/reboot) >/dev/null 2>&1 &",
                       timeout=30, check=False)
            except Exception as e:
                log.debug("the agent would not take a restart: %s" % e)
            else:
                log.info("restart asked for through the agent instead")
                if wait_until_down(self.host, timeout=self.GOING_DOWN, quiet=True):
                    log.ok("the unit is restarting")
                return True
        # Last, and the one that works when everything else has gone: the
        # shell the hub falls back to when core_services is not serving epsh.
        # It answers with no password, offers exactly `help`, `?`, `reboot`
        # and `quit`, and that `reboot` restarts the unit. Measured on
        # K0008009 on 2026-12-09, on a unit with no epsh, no agent and a
        # control channel that accepted `rebootDevice` and ignored it.
        if cli.local_reboot(self.host):
            log.ok("restart asked for through the unit's own local shell")
            if wait_until_down(self.host, timeout=self.GOING_DOWN, quiet=True):
                log.ok("the unit is restarting")
                self.restart_works = True
                return True
            log.warn("even the local shell's `reboot` did not take it down")
        if asked:
            # Nothing left that can be asked from here. Said plainly, because
            # the alternative is a 420 s wait and a second attempt that does
            # the same thing.
            log.fail("this unit will not restart on any route there is: its "
                     "control channel, its agent and its own local shell.")
            log.warn("pull its power for ten seconds and plug it back in. "
                     "Nothing has been written to the unit.")
            return False
        return False

    def _disarm(self):
        """Put the switch file back to nothing, through the CLI, with no root.

        Used when a run gives up having learnt that nothing of ours ran: the
        payload is then no help to a later run, and a firmware whose children
        cannot exec it is left unable to draw anything at all while it sits
        there. `clr-cmdline-switch` reports success and leaves the file alone,
        so this sets an empty one instead.
        """
        try:
            with self._session(quick=True) as sess:
                # A space, not an empty argument: epsh answers an empty one
                # by writing the word `<string>` into the file (measured).
                sess.run("devtools set-cmdline-switch %s"
                         % cli.quote_arg(control.CLEAR),
                         total=40, require=False)
            self.st.set(payload_set=False)
            log.ok("the switch file is empty again, so the unit is as it was")
            return True
        except (cli.CliError, JobError) as e:
            log.warn("could not clear the switch file (%s). Run `peek %s` or "
                     "`unlock` again to replace it; a unit left with a payload "
                     "its browser cannot start may not draw anything until "
                     "then" % (str(e)[:80], self.host))
            return False

    def ask_the_unit(self, expect=None):
        """Read the payload's own trace off the unit, running nothing on it.

        The browser's debugging port is part of the payload, so on any unit
        that took the switch at all this works, and it is the only thing that
        separates the two silences that look identical from here:

          the shell ran and the download failed - the trace file is there and
          says what the download complained about

          nothing ran at all - no trace file, so the browser kept our command
          line without ever starting a child through it, and another shape is
          the next thing to try

        Returns 'fetch', 'shape', 'agent' or None, and says what it found.
        """
        if self.opt.no_cdp:
            return None
        # A closed debugging port used to end this, and on the unit all of
        # this exists for it ends it every time: that unit's app is not
        # drawing, so its browser never opens the port, so nothing was ever
        # read off it - including the one file that says where this firmware
        # keeps the switch file. Borrowing a browser is exactly the cure, and
        # it needs no port to start with: it logs in, stores the debugging
        # port on its own, reads, and puts the switches back.
        closed = not identify.tcp_open(self.host, CDP_PORT, 3.0)
        if closed:
            log.info("its debugging port is closed as well, so the browser never "
                     "picked up the command line we stored for it - borrowing a "
                     "browser to read the unit's own files anyway")
        # The trace first, then everything a silent run needs explaining:
        # where this firmware keeps its switch file and what it could have
        # downloaded with. Reading them here costs ten seconds of a run that
        # has already failed.
        paths = [control.ERR_PATH, control.SCRIPT_PATH, control.PY_ERR] + [
            p for p in peek.DEFAULT if p != control.ERR_PATH]
        if expect and self.flag_path not in paths:
            paths.append(self.flag_path)
        got = {} if closed else peek.read_now(self.host, paths)
        if not got:
            # Its own browser has no page, which is the state the trace exists
            # for: a unit whose renderers die leaves the trace on disk with
            # nothing able to read it. The debugging port alone renders on
            # that firmware, and /tmp survives a browser restart, so borrow a
            # working browser rather than give up here.
            log.info("nothing on its debugging port would read a file, so "
                     "borrowing a browser that works: the switch file goes to "
                     "the debugging port alone for a moment, which leaves "
                     "what is on disk alone")
            try:
                # Bounded waiting for a session slot: this is the middle
                # of a run, and a run can restart the unit to clear a wedged
                # shell - which is both quicker and the actual cure.
                got = peek.run(self.host, self.passwords(), paths=list(paths),
                               cmdline=False, find=False,
                               quick=dapi.reachable(self.host, timeout=3.0)) or {}
                self.st.set(payload_set=False)
            except Exception as e:
                log.debug("could not borrow a browser: %s" % e)
                got = {}
        self.say_browser_argv(expect)
        was = self.flag_path
        named = peek.say_findings(got)
        if named and named != was:
            self.st.set(flag_path=named)
            self.flag_found = named
            log.warn("the payload told its shell to run %s, and this unit "
                     "keeps that file at %s - so the shell was handed a path "
                     "that is not there, which leaves exactly this silence"
                     % (was, named))
            if getattr(self.opt, "flag_path", None):
                log.info("--flag-path %s is dropped: the unit's own launcher "
                         "script is the authority on where that file is"
                         % self.opt.flag_path)
            return "path"
        # The interpreter's own complaint, if the Python this tool carries was
        # the thing that would not start. Worth more than the marker: a torn
        # unpack and a firmware whose libc is too old both say "would not
        # run", and this is the sentence that tells them apart.
        pyerr = (got.get(control.PY_ERR) or "").strip()
        if pyerr and not pyerr.lower().startswith(("file not found",
                                                   "err_file_not_found")):
            log.warn("the Python this tool sent said: %s"
                     % pyerr.replace("\n", " | ")[:400])
        err = got.get(control.ERR_PATH)
        script = got.get(control.SCRIPT_PATH)
        # What the hub really stored, which no unit has ever confirmed except
        # through its own CLI - and on the unit this exists for, the CLI does
        # not answer the command that sets it. No verdict is drawn from this:
        # the browser renders the file rather than serving it, so what comes
        # back is near enough to read and not near enough to compare.
        stored = (got.get(self.flag_path) or "").strip()
        if expect and stored:
            log.info("its switch file holds %d characters (%d were sent)"
                     % (len(stored), len(expect.strip())))
            if not stored.startswith("--"):
                log.warn("and it does not start with a switch, so the CLI did not "
                         "store what it was given: %s" % stored[:200])
            log.debug("switch file: %s" % stored[:600])
        if err is None:
            if closed and not got:
                log.info("its debugging port never opened and a browser could "
                         "not be borrowed either, so nothing of this unit's own "
                         "files could be read and there is no saying what "
                         "happened")
            else:
                log.info("its debugging port answers, but nothing on it would "
                         "read a file for us, so there is no saying what "
                         "happened")
            return None
        if not err.strip().startswith(control.SHELL_RAN):
            log.warn("the unit has no %s, so the shell in the payload never ran: "
                     "the browser has our command line and is not starting any "
                     "child through it" % control.ERR_PATH)
            # Said out loud because the two cases need different work, and only
            # one of them is something this tool can keep trying: either this
            # browser does not launch children the way the shape expects - and
            # another shape may - or this firmware's app does not accept those
            # switches at all, in which case no shape ever will and a different
            # kind of hook is needed.
            log.info("either this browser launches its children some other way, "
                     "which another shape may reach, or this firmware's app "
                     "takes the debugging port and ignores the rest. "
                     "`dolby-liberace probe %s` tries every way in and says "
                     "which of the two it is" % self.host)
            return "shape"
        said = err.strip()[len(control.SHELL_RAN):].strip()
        if script and script.strip():
            log.ok("the payload's shell ran and %s is on the unit, so the "
                   "download works and the agent is what failed"
                   % control.SCRIPT_PATH)
            return "agent"
        log.warn("the payload's shell ran on the unit and every download in it "
                 "failed, which is why nothing came back")
        if said:
            log.warn("the unit said: %s" % said.replace("\n", " | ")[:400])
        else:
            log.warn("and it said nothing about why")
        return "fetch"

    def say_browser_argv(self, expect=None):
        """Print the browser's own command line, and what it did to ours.

        The only reading of this that is not an inference. Our switches are
        not on `/proc/<pid>/cmdline` - wal-e appends them to its own command
        line inside the process - the hub's syslog truncates its line before
        they appear, and /proc cannot be read through the browser. This asks
        the browser, over the websocket it serves whether or not any renderer
        is alive.
        """
        argv, why = control.browser_argv(self.host, CDP_PORT)
        if not argv:
            log.info("the browser would not say what it was started with: %s"
                     % why)
            if why and "automation" in why.lower():
                log.info("that is the switch this tool stores anyway, so a "
                         "unit that says this is running an older command "
                         "line than the one we just set")
            return None
        ours = [a for a in argv if a in (expect or "")] if expect else []
        log.info("the browser was started with %d arguments, %d of them ours"
                 % (len(argv), len(ours)))
        log.debug("browser argv: %s" % " ".join(argv))
        if not expect:
            return argv
        verdicts = control.how_it_split(expect, argv)
        bad = [(t, v) for t, v in verdicts if v != "whole"]
        for tok, verdict in verdicts:
            log.debug("    %-10s %s" % (verdict, tok[:120]))
        if not bad:
            log.ok("every switch we stored reached the browser whole, so the "
                   "launcher splits the file the way a shell would")
            return argv
        for tok, verdict in bad:
            if verdict == "quoted":
                log.warn("this firmware does NOT take the quotes off: the "
                         "browser got %s, so the program named inside it does "
                         "not exist and every child through it dies"
                         % tok[:120])
            elif verdict == "split":
                log.warn("%s arrived without its second word, so this "
                         "firmware drops the quotes and splits the value"
                         % tok.split(" ", 1)[0])
            else:
                log.warn("%s never reached the browser at all, so this "
                         "firmware keeps only the switches it knows"
                         % tok.split("=", 1)[0])
        return argv

    def _why_no_agent(self, ctl):
        """Say which of the two things went wrong, because the cures differ.

        If the hub never fetched the agent, it could not open a connection to
        this computer, and on Windows that is almost always the firewall: the
        first time a program listens for incoming connections Windows asks, and
        a refused or unanswered prompt leaves the port blocked with no sign of
        it. If the hub did fetch the agent but never checked in, the connection
        works and something on the hub went wrong instead.
        """
        where = "%s:%d" % (ctl.advertise, ctl.port)
        # What the payload itself last said, which on a firmware with no
        # interpreter is the whole answer: the agent was downloaded and
        # there was nothing on the unit to run it with. Read before the
        # fetch count, because "downloaded but never checked in" is true
        # of every one of these and explains none of them.
        # Only this attempt's marks. They are kept for the whole run, so a
        # second attempt's silence was being explained with the first one's -
        # and the snapshot taken when the payload was written already says how
        # many there were by then.
        was = getattr(self, "_progress_was", None)
        from_ = was[2] if was else 0
        told = dict((st, why) for st, why in getattr(ctl, "stages", [])[from_:])
        said = list(told)
        for stage, why in (
                ("noagent",
                 "the payload's shell ran on the unit and could not download "
                 "the agent from this computer, so the unit can reach us for "
                 "the script and not for the next file. `probe` lists what it "
                 "could download with."),
                ("pythonbroke",
                 "the Python this tool carries unpacked on the unit and would "
                 "not run. That is this tool's to fix, not the unit's: send "
                 "the debug log on."),
                ("nounpack",
                 "this firmware has no Python, and no gzip or tar to unpack "
                 "the one this tool carries. `probe` lists what it does have."),
                ("nopythondl",
                 "this firmware has no Python, and the 10 MB one this tool "
                 "carries never finished downloading - the unit can reach "
                 "this computer for small files but not for that."),
        ):
            if stage in said:
                self.hint = "python"
                if told.get(stage):
                    # The unit's own words for it, carried back with the
                    # marker. On this firmware the browser has no page to
                    # read the file with, so this is the only account of it.
                    log.warn("the unit said: %s" % told[stage][:300])
                return why
        if "agentlive" in said and self.opt.fresh_payload:
            self.hint = "agent"
            return ("an agent of this run is already running on the unit and "
                    "holding its slot, so the one the payload just started "
                    "stood down. Run this again without --fresh-payload and it "
                    "uses the one that is there.")
        if ctl.agent_fetches:
            self.hint = "agent"
            return ("the hub downloaded the agent %d times but it never checked in, so it "
                    "is starting and dying. The payload is still set, so running this "
                    "again picks up where it left off." % ctl.agent_fetches)
        # The payload this run actually set, not one rebuilt from state: the
        # shape being tried is only written to state once it has worked, so a
        # rebuild here would count the characters of a different shape.
        self.hint = self.ask_the_unit(self.last_payload)
        for line in child_report(self.hub_lines):
            log.info(line)
        told = read_hub_log(self.hub_lines)
        if told:
            log.warn("the unit's own log says why, %d lines of it:"
                     % len(self.hub_lines))
            for needle, n, why in told:
                log.warn("  %-34s %4d   %s" % (needle, n, why))
            # Not over a path that was wrong: a browser handed a missing
            # subprocess path cannot start a child either, and says so in
            # the same words. The path is the one of the two that is fixable.
            if (self.hint != "path"
                    and any(t[0] == "unsupported native service" for t in told)):
                self.hint = "browser"
                return ("this unit's browser cannot start a renderer at all - "
                        "its own log says so %d times - so there was never "
                        "anything for the payload to run in. That is upstream "
                        "of this tool. `probe --only plain %s --syslog` says "
                        "whether it renders with no switches of ours at all, "
                        "which is the next thing worth knowing."
                        % (sum(t[1] for t in told
                               if t[0] == "unsupported native service"),
                           self.host))
        if self.hint == "path":
            return ("the payload was pointing its shell at a file this unit does "
                    "not have, so nothing in it ever ran and it never checked in. "
                    "The unit has named its own switch file and this run arms "
                    "again with it.")
        if self.hint == "fetch":
            return ("the payload ran on the unit and could not download anything from "
                    "this computer, so %s is reachable for the browser and not for the "
                    "shell. The unit's own complaint is above." % where)
        for line in ctl.nothing_back()[1:]:
            log.info(line)
        log.info("if this unit's browser renders but never runs what we store "
                 "for it, the next thing to read is where it keeps that file: "
                 "`dolby-liberace peek %s` says, without root and without "
                 "running anything on it. A unit that keeps it somewhere other "
                 "than %s is being pointed at a file that is not there, and "
                 "`unlock --flag-path` is then the whole fix."
                 % (self.host, control.FLAG_PATH))
        return ("the hub never connected to this computer on %s, so nothing of ours ran "
                "on it and nothing has been changed on the unit." % where)

    def report_facts(self, f):
        log.ok("root on the hub: %s" % f.get("uname", "?"))
        if f.get("bios_cntl") is None:
            return
        cntl = f["bios_cntl"]
        # the bits, taken from the register rather than from whatever the agent
        # happened to name them
        log.info("BIOS_CNTL %#04x: BIOSWE=%d BLE=%d SMM_BWP=%d%s"
                 % (cntl, cntl & 1, (cntl >> 1) & 1, (cntl >> 5) & 1,
                    "   (BIOS Lock is ON)" if (cntl >> 1) & 1 else "   (unlocked)"))

    # ---- 7. back up -----------------------------------------------------
    def phase_backup(self, ctl):
        """Keep the unit's own flash, and return what is on the chip right now.

        The backup is the first read ever taken of this unit and is never
        written over, but the patch has to be worked out from the chip's current
        contents - the firmware rewrites some of NVRAM on every boot, and a run
        after an earlier one would otherwise re-apply changes already there.
        """
        self.step("backing up the flash")
        stage.stage_tools(ctl, self.opt.flashrom)
        name = self.st.get("serial")
        if not name:
            # The agent reads it out of the unit's own `.client.json`, so a
            # run that got this far without one can still ask. Filing a unit
            # as `hub-original.bin` means the next unit with no serial finds
            # that file and is told "backup already kept".
            name = ((ctl.facts or {}).get("serial") or "").strip()
            if name:
                log.info("the unit's own files say it is %s; using that for "
                         "the names of the files kept here" % name)
                self.st.set(serial=name,
                            serial_id=identify.serial_id(name))
        if not name:
            self.fail(
                "this unit will not say what its serial is, and its own flash "
                "has to be kept under a name that is its own - filing it as "
                "`hub` means the next unit that does this finds that file and "
                "is told its backup is already kept. Pass `--serial K000xxxx`.")
        # Where this unit's own untouched flash already is, in the order that
        # cannot be wrong: what this unit's state file says, then the places
        # older versions put it - a folder beside the program, and that
        # folder under an older product name. Only then is a new one taken.
        # Getting this wrong means reading a unit that is no longer stock and
        # filing that read as its original, which cannot be undone.
        kept = self.st.get("backup")
        dest = (kept if kept and os.path.exists(kept)
                else state.existing_backup(name)
                or os.path.join(state.backups_dir(), "%s-original.bin" % name))
        have_backup = os.path.exists(dest)
        # Into the state folder either way. The first read used to be given
        # the backup's final name straight away, so a run whose two reads
        # disagreed - or that died between them - left an unconfirmed read
        # under `<serial>-original.bin`, and the next run found it by name and
        # trusted it. That file is what `restore` erases and writes 6 MB from,
        # and it verifies the chip against the same file, so a wrong byte in
        # it goes on the chip and passes.
        target = self.st.file("current.bin" if have_backup else "read1.bin")
        data, d1 = stage.read_flash(ctl, target,
                                    label="current" if have_backup else "read1")
        self.st.set(current=target, current_sha=d1)
        if have_backup:
            with open(dest, "rb") as f:
                kept = f.read()
            log.ok("backup already kept: %s (sha256 %s)" % (dest, stage.sha(kept)[:16]))
            if d1 != stage.sha(kept):
                log.info("the chip has moved on from the backup, as it does on every boot")
            self.check_backup_is_this_unit(data, kept, dest)
            self.st.set(backup=dest, backup_sha=stage.sha(kept))
            self.st.done("backup")
            return data
        _, d2 = stage.read_flash(ctl, self.st.file("read2.bin"), label="read2")
        if d1 != d2:
            # the firmware does not touch NVRAM while the OS is up, so two reads
            # a few seconds apart must be identical or something is wrong
            self.fail("the two reads differ (%s vs %s); not trusting the backup"
                      % (d1[:16], d2[:16]))
        os.unlink(self.st.file("read2.bin"))
        log.ok("two reads agree: %s" % d1)
        # Only now does it get the name that means "this unit's own flash".
        # And only now is it asked whether what it holds is a stock unit: a
        # file called `-original` that is really a unit somebody had already
        # fixed would make a later `restore` write the fixed image back and
        # print THIS UNIT IS BACK TO STOCK.
        dest = self._name_the_backup(data, dest)
        os.replace(target, dest)
        self.st.set(backup=dest, backup_sha=d1, current=dest, current_sha=d1)
        self.st.done("backup")
        return data

    def _name_the_backup(self, data, dest):
        """`-original.bin` for a stock unit, `-as-found.bin` for anything else."""
        from . import restore
        try:
            facts = restore.stock_facts(data)
        except Exception as e:
            log.debug("could not say whether this read is stock: %s" % e)
            return dest
        if facts.get("stock"):
            return dest
        asfound = dest.replace("-original.bin", "-as-found.bin")
        log.warn("this unit was NOT stock when it was first read, so its kept "
                 "flash is called %s rather than -original.bin"
                 % os.path.basename(asfound))
        log.warn("a `restore` to this file puts the unit back to how it was "
                 "found, which is not the same as putting it back to stock.")
        return asfound

    def check_backup_is_this_unit(self, data, kept, path):
        """Is the file we are about to trust this board's own flash?

        Everything about a unit is keyed by its address, so a second unit that
        turns up on the first one's address inherits its serial, its power user
        key and its backup pointer - and `phase_backup` then says "backup
        already kept" about another board's flash, with no copy of this one's
        taken before it is written. The GbE region holds this board's MAC and
        is never written by this tool, so one comparison settles it.
        """
        from . import restore
        for name, lo, hi in restore.REGIONS:
            if name != "GbE":
                continue
            if bytes(data[lo:hi]) == bytes(kept[lo:hi]):
                return True
            log.fail("the kept flash at %s is NOT this unit's: its GbE region "
                     "holds a different hardware address" % path)
            self.fail(
                "this unit's address has a different unit's flash filed "
                "against it. Nothing has been written. Move %s aside and run "
                "this again, and this unit's own flash will be kept before "
                "anything is." % path)
        return True

    # ---- 9. the patch ---------------------------------------------------
    def phase_patch(self, data, append=False):
        self.step("working out the patch")
        img, patch, counts, lines = stage.compute_patch(
            data, self.opt.keep_bios_lock, self.opt.keep_pk, append)
        self.patch_appends = bool(counts.get("Timeout.added"))
        for line in lines:
            log.info(line)
        log.info("counts: %s" % json.dumps(counts, sort_keys=True))
        # What the fix could not reach on this firmware: a kind of record it
        # found none of at the length it edits. Said before anything is
        # written, because an empty patch on a unit whose records are laid out
        # differently reads exactly like a unit that is already done. Keyed on
        # what was found rather than on what was skipped - this unit has a
        # six-byte entry named `Setup` beside its two real ones, and every
        # chain's later links carry no name at all.
        missing = [n for n, got in
                   (("Setup", counts.get("Setup.BiosLock")
                     or self.opt.keep_bios_lock),
                    ("AMITSESetup", counts.get("AMITSESetup")),
                    ("SecureBootSetup", counts.get("SecureBootSetup")))
                   if not got]
        self.st.set(fix_missing=missing)
        if missing:
            log.fail("this unit's firmware lays out %s differently from the "
                     "build this fix was written against, so nothing inside "
                     "%s was read or changed"
                     % (" and ".join(missing),
                        "them" if len(missing) > 1 else "it"))
            log.warn("that means %s"
                     % " and ".join(
                         {"Setup": "BIOS Lock is still set in NVRAM",
                          "AMITSESetup": "any BIOS password is still set",
                          "SecureBootSetup":
                              "Attempt Secure Boot and Factory Key Provision "
                              "are still set"}[n] for n in missing))
            log.info("the offsets inside those records are build-specific and "
                     "have to be read out of this unit's own dump, which is "
                     "kept beside this program. Everything else below is "
                     "still applied.")
        if not patch:
            log.ok("the chip already has everything the fix wants"
                   if not missing else
                   "there is nothing left to change in the records this fix "
                   "can read")
        name = self.st.get("serial") or "hub"
        path = self.st.file("%s-nvfix.bin" % name)
        with open(path, "wb") as f:
            f.write(img)
        with open(self.st.file("nvfix.patch"), "w", newline="\n") as f:
            for off, old, new in patch:
                f.write("%#09x %#04x %#04x\n" % (off, old, new))
        self.st.set(patched=path, patched_sha=stage.sha(bytes(img)),
                    patch_bytes=len(patch), counts=counts)
        log.ok("built %s (sha256 %s), %d bytes differ"
               % (os.path.basename(path), stage.sha(bytes(img))[:16], len(patch)))
        return bytes(img), patch

    # ---- 11-12. write and verify ---------------------------------------
    def phase_write(self, ctl, img, patch, facts):
        self.step("writing the flash")
        if not patch:
            log.ok("nothing to change: this unit already has every byte the fix wants")
            self.st.set(write_applied=0, write_pending=0)
            self.st.done("write")
            return True

        writer, why = choose_writer(facts, self.opt.writer)
        if why:
            log.warn(why)
        if facts.get("ble") and facts.get("smm_bwp"):
            log.info("BIOS Lock and SMM_BWP are both on, so the writer opens the "
                     "InSMM.STS window with SmiFlash's write-enable SMI and programs "
                     "through it")
        elif facts.get("ble"):
            log.warn("BIOS Lock is on (BLE=1) but SMM_BWP is clear, so a write cycle can "
                     "still get through whenever BIOSWE happens to be 1. This has never "
                     "been seen on a unit of this build, so treat it as untried.")
        log.info("writer: %s" % writer)

        # Asked BEFORE anything is opened up. Setting BIOSWE first and asking
        # afterwards left a unit told "no" with its BIOS region writable from
        # the operating system until it next rebooted - a run that is refused
        # has to leave the machine exactly as it found it.
        if not self.ask("program %d bytes into the NVRAM of %s?" % (len(patch), self.host)):
            self.fail("not writing")

        if writer == "flashrom":
            res = stage.set_biosw(ctl, True)
            if not res.get("stuck"):
                after = res.get("after", 0)
                log.fail("BIOSWE would not stay set (BIOS_CNTL %#04x: BLE=%d SMM_BWP=%d), "
                         "so the BIOS region is not writable from the OS at all."
                         % (after, (after >> 1) & 1, (after >> 5) & 1))
                try:
                    stage.set_biosw(ctl, False)
                except Exception as e:
                    log.debug("could not put BIOSWE back: %s" % e)
                self.fail("not writing")
            log.ok("BIOSWE set, flash is writable")

        if writer == "spi":
            out = stage.spi_patch(ctl, patch, tries=self.opt.tries)
            for line in out.strip().splitlines():
                log.info(line)
            programmed, already, failed, cycles, stale = stage.parse_spi_result(out)
            log.info("the writer programmed %d, found %d already done, failed on %d, "
                     "using %d write cycles" % (programmed, already, failed, cycles))
            if stale:
                log.warn("%d bytes no longer held what the patch was worked out "
                         "from, so the writer left them alone. Something wrote "
                         "NVRAM between the read and the write; run this again "
                         "and the patch is worked out afresh." % stale)
                return False
            if not programmed and not already and failed:
                log.fail("not one write cycle reached the chip. On a unit with "
                         "BIOS Lock on that means the firmware's own write "
                         "window never opened - the lines above say whether "
                         "SmiFlash's write-enable SMI ran at all - and with "
                         "the lock on there is no other way into the BIOS "
                         "region from the operating system.")
        elif writer == "afu":
            out = stage.afu_patch(ctl, patch)
            for line in out.strip().splitlines():
                log.info(line)
        else:
            out = stage.write_image(ctl, img, label="nvfix")
            for line in out.strip().splitlines()[-12:]:
                log.info(line)

        self.step("verifying by reading the chip back")
        back, digest = stage.read_flash(ctl, self.st.file("after-write.bin"), label="after")
        applied, stale = stage.patch_status(back, patch)
        if stale:
            log.fail("%d of %d byte changes did not take" % (len(stale), len(patch)))
            for off, old, new, got in stale[:10]:
                log.fail("  %#09x wanted %#04x, found %#04x" % (off, new, got))
            log.warn("nothing was corrupted: a write cycle the chipset blocked changes no "
                     "bytes at all, and every byte that did take stays. Running the same "
                     "thing again carries on from here.")
            self.st.set(write_applied=applied, write_pending=len(stale))
            return False
        log.ok("all %d byte changes are on the chip" % len(patch))
        self.nvram_written = True
        if getattr(self, "patch_appends", False):
            self.wrote_prompt = True
        self._report_state(back)
        stage.set_biosw(ctl, False)
        log.info("BIOSWE put back to 0")
        if facts.get("ble"):
            log.ok("BIOS Lock is off in NVRAM now, so after the next boot the flash is "
                   "writable the ordinary way")
        self.st.set(write_applied=applied, write_pending=0, after_sha=digest)
        self.st.done("write")
        return True

    # ---- 8. is this board the one we know? ------------------------------
    def check_board(self, ctl):
        """Read the things that are assumed from one unit, from this unit."""
        self.step("checking this board")
        stage.stage_helper(ctl, "board.py")
        out = ctl.sh("%s %s/board.py check 2>&1" % (ctl.python, stage.HUB_DIR),
                     timeout=120, check=False)
        got = {}
        for line in out.strip().splitlines():
            log.info(line)
            parts = line.strip().split()
            if len(parts) >= 2 and parts[0] in self.BOARD_KEYS:
                got[parts[0].lower()] = parts[1]
        self.st.set(board=got)
        return got

    # The machine-readable lines `board.py check` prints, and what each one
    # decides. Everything here is read off this board rather than assumed
    # from the one this was developed against.
    BOARD_KEYS = ("BOOTGUARD", "JEDEC", "DENSITY", "ERASEBLOCK", "FLOCKDN",
                  "DESCLOCK", "PROTECTED", "PROTECTEDBIOS", "BIOSWINDOW",
                  "FLASH")

    def board_blocks_a_write(self, board):
        """A sentence saying why this board cannot be written, or None.

        Each of these is a write that would change no bytes while every layer
        above reported success, which is the one failure this tool must never
        have: a protected range drops the cycle, and an erase larger than
        4 KB takes away bytes nothing has a copy of.
        """
        if board.get("protectedbios"):
            return ("this board has %s covering the BIOS region, so every "
                    "write cycle inside it is dropped whatever BIOS_CNTL "
                    "says. A unit locked down like this needs a programmer."
                    % board["protectedbios"])
        block = board.get("eraseblock")
        if block:
            try:
                n = int(block, 0)
            except ValueError:
                n = None
            if n and n != 0x1000:
                return ("this board's flash erases in %#x byte blocks, and "
                        "every erase here is written as 4 KB - so an erase "
                        "would take away bytes nothing has a copy of"
                        % n)
        density = board.get("density")
        if density:
            try:
                n = int(density, 0)
            except ValueError:
                n = None
            if n and n != stage.FLASH_SIZE:
                return ("this board's flash part is %d MiB and every offset "
                        "here is for a 16 MiB part" % (n >> 20))
        return None

    def phase_setup_prompt(self, ctl, facts):
        """Add the setup prompt's NVRAM entry, once flashrom can write it."""
        if not can_append(facts, self.opt.writer):
            log.warn("BIOS Lock is still on in hardware, so the %d s setup "
                     "prompt was not added; running unlock again adds it"
                     % biosfix.SETUP_PROMPT_SECONDS)
            return True
        self.step("adding the %d s setup prompt" % biosfix.SETUP_PROMPT_SECONDS)
        # The pin first, while the chip and the firmware's copy of NVRAM
        # agree, so the restart after this write comes back to Dolby OS.
        self.pin_this_boot(ctl)
        data, _ = stage.read_flash(ctl, self.st.file("before-prompt.bin"),
                                   label="before-prompt")
        img, patch = self.phase_patch(data, append=True)
        if not patch:
            return True
        return self.phase_write(ctl, img, patch, facts)

    # ---- full mode: the DXE modules -------------------------------------
    def _no_full(self, why):
        """Say why the module rebuild is being skipped, and carry on.

        It used to end the run, which on a unit whose NVRAM fix is written and
        verified means no tidy-up, no boot order, no mark and an agent left
        polling - for the sake of the half of the fix that only stops the
        setup password coming back when the coin cell dies. Everything that
        would leave a unit unsafe to restart still raises.
        """
        log.warn("the deeper fix is not being applied to this unit: %s" % why)
        log.ok("the NVRAM fix is written and verified, and that is what "
               "unlocks it - no BIOS password, Secure Boot off, BIOS Lock off")
        log.info("the module rebuild only stops the setup password coming back "
                 "if the coin cell ever dies, and `--mode nvram` skips it "
                 "without this message")
        self.st.set(full_skipped=why)
        return "skipped"

    def phase_full(self, ctl, facts):
        """Rebuild the two DXE modules so the fix cannot come back.

        Different in kind from the NVRAM patch, and the difference matters:

          * the DXE volume is LZMA compressed, so changing a few bytes inside a
            module re-emits the whole compressed section - about 2.17 MB - which
            means this write needs an **erase**, unlike everything else here;
          * an erase can only be done once BIOS Lock is off in hardware, and
            that needs the reboot the NVRAM fix has just made possible. The
            payload is kept across it so the agent comes back by itself and no
            second shell session is needed;
          * it is checked against Boot Guard first. If Boot Guard were enforced,
            a patched DXE volume prints "Boot Guard verified failed" and powers
            off, and that is a board only a programmer can recover.

        Nothing is rebooted until every written byte has been read back.
        """
        board = self.check_board(ctl)
        why = self.board_blocks_a_write(board)
        if why:
            return self._no_full(why)
        bg = board.get("bootguard")
        if bg != "off":
            return self._no_full(
                "full mode needs Boot Guard to be off and this board says %s."
                % (bg or "unknown"))
        log.ok("Boot Guard is off, so the DXE volume is not hash-checked")

        self.step("building the full-mode image from this unit's own flash")
        data, _ = stage.read_flash(ctl, self.st.file("before-full.bin"), label="before-full")
        # Where this unit keeps its DXE volume, read out of its own flash.
        # On this firmware that is 0xa50000-0xdd0000, which is what the two
        # constants here used to say - but a build that moved it would have
        # had the old window erased and rewritten, the old window verified,
        # and success reported while the rebuilt modules went nowhere.
        volume = biosfix.dxe_volume_range(data)
        if not volume:
            return self._no_full("this unit's flash has no firmware volume "
                                 "above %#x, so there is no DXE volume to "
                                 "rebuild." % 0xA00000)
        vol_lo, vol_end = volume
        try:
            img, _, _, lines, rng = biosfix.compute_full_patch(
                data, self.opt.keep_bios_lock, self.opt.keep_pk)
        except biosfix.AlreadyFull:
            log.ok("the DXE modules on this unit are already the rebuilt ones, so there "
                   "is nothing to erase")
            self.st.done("full")
            return True
        except biosfix.FixError as e:
            return self._no_full("full mode cannot be built for this unit's "
                                 "firmware: %s" % e)
        for line in lines:
            log.debug(line)
        log.ok("module changes land in %#x-%#x, %s"
               % (rng[0], rng[1], log.human(rng[1] - rng[0] + 1)))
        if not (vol_lo <= rng[0] <= rng[1] < vol_end):
            return self._no_full(
                "the rebuilt modules changed bytes outside this unit's DXE "
                "volume (%#x-%#x against %#x-%#x), so nothing is being written"
                % (rng[0], rng[1], vol_lo, vol_end))
        path = self.st.file("%s-fullfix.bin" % (self.st.get("serial") or "hub"))
        with open(path, "wb") as f:
            f.write(img)
        self.st.set(full_image=path, full_sha=stage.sha(img))

        if not self.ask("erase and rewrite the DXE volume of %s? This is the one write "
                        "that needs an erase." % self.host):
            return self._no_full("nothing said yes to erasing the DXE volume.")

        self.step("writing the DXE volume")
        self.mark_unsafe(
            "the DXE volume of this unit's BIOS is being erased and rewritten "
            "(%#x-%#x). Until it verifies, this unit has no DXE core and will "
            "not survive a restart." % (vol_lo, vol_end - 1),
            pending_dxe={"image": path, "lo": vol_lo, "hi": vol_end})
        out = stage.write_region(ctl, img, "dxe", vol_lo, vol_end - 1)
        for line in out.strip().splitlines()[-14:]:
            log.info(line)
        if "rc=0" not in out:
            # not fatal here: the read-back below is what decides, and it
            # refuses to reboot a volume that did not take. Saying it now
            # just makes the log make sense.
            log.warn("flashrom did not report success; the read-back below is what "
                     "decides whether this unit is safe to restart")

        self.step("verifying the DXE volume byte for byte before any reboot")
        back, _ = stage.read_flash(ctl, self.st.file("after-full.bin"), label="after-full")
        if back[vol_lo:vol_end] != img[vol_lo:vol_end]:
            bad = sum(1 for i in range(vol_lo, vol_end) if back[i] != img[i])
            log.fail("%d bytes in the DXE volume do not match what was written" % bad)
            self.fail(
                "the DXE volume did not verify, so this unit is NOT being "
                "rebooted. The image that should be on it is kept at %s and "
                "running the same command again writes it from that file - it "
                "does not try to rebuild it from a chip that is now torn, "
                "which cannot be done. Do not restart the unit in between."
                % path)
        log.ok("the whole DXE volume matches, so it is safe to reboot")
        self.st.set(pending_dxe=None)
        self.mark_safe()
        self.st.done("full")
        return True

    def _report_state(self, image):
        """What the unit reports after a write, read from the image we just took."""
        from . import restore
        try:
            facts = restore.stock_facts(image)
        except Exception as e:
            log.debug("could not read the settings back: %s" % e)
            return None
        self.step("what this unit reports now")
        restore.print_stock_facts(facts,
                                  bios_cntl=(self.facts or {}).get("bios_cntl"),
                                  later=not getattr(self, "wrote_prompt", False))
        self.st.set(stock_facts=facts)
        return facts

    def unlock_hardware(self, ctl, facts, what="the firmware"):
        """Get BIOS Lock off in hardware, which costs one reboot.

        The NVRAM fix clears the lock in the stored settings, but the hardware
        latches it at reset, so flashrom still cannot write the BIOS region until
        the unit has restarted. Both the DXE rebuild and the microcode update
        need flashrom, so this happens once and they share it.

        The payload is put back just for the reboot, so the agent returns by
        itself and no shell session is needed - and then taken away again, to
        stop the browser starting an agent every few seconds for the rest of
        the run. (That churn used to kill the working agent; see
        `_orphan_agent`.)

        A unit an earlier run unlocked has the lock off already, and is
        restarted here only when this run has written its NVRAM: the boot
        order after this is variable writes, and the firmware is still serving
        the copy it took at boot (see `pin_this_boot`).

        A unit whose out-of-box setup was never finished has it marked done
        just before this restart, because the hub restarts itself for that
        anyway. Left to the splash screen at the end, that restart came after
        the run and took the app's URL and the USB boot it had just armed.
        """
        written = getattr(self, "nvram_written", False)
        setup = not self.unsafe and splash.setup_pending(self.host)
        if not facts.get("ble") and not written and not setup:
            return facts
        if facts.get("ble") and "Setup" in (self.st.get("fix_missing") or []):
            # A reboot cannot clear a lock that was never cleared in NVRAM,
            # and the register is the one thing here that does not depend on
            # the layout - so say it now rather than spend a reboot finding
            # out.
            self.fail(
                "BIOS Lock is on in hardware and this unit's Setup record is "
                "not the layout this fix knows, so it was never cleared in "
                "NVRAM and a reboot would not change that. Everything this "
                "fix could reach is applied and verified. Send this unit's own "
                "dump - %s - and the offset for this firmware build can be "
                "found in it." % self.st.get("backup"))
        if facts.get("ble"):
            self.step("rebooting so BIOS Lock is off in hardware before %s is "
                      "written" % what)
        elif written:
            self.step("rebooting so the firmware reads the new settings before "
                      "anything else is written")
        else:
            self.step("rebooting to finish this unit's out-of-box setup")
        # This is the first restart after the NVRAM fix, so it is the first
        # boot of this unit's life with Secure Boot off - which means it is
        # also the first boot on which an unsigned USB installer can start.
        # A `BootNext` pointing at removable media, left pending by the last
        # step of an earlier run, has been refused on every boot until now and
        # is honoured on this one: the unit boots the operator's installer in
        # the middle of a run, with the DXE rebuild and the microcode still to
        # do. Seen on a friend's unit on 2026-12-09, which needed somebody to
        # boot it back by hand before the run could carry on.
        #
        # So the override is taken away before this reboot rather than after
        # it - and before the NVRAM write, not here, because by this point the
        # chip and the firmware's own copy of NVRAM disagree and a variable
        # write would make the firmware put its copy back (see
        # `pin_this_boot`). `_unlock` does it before `phase_write`.
        self.pin_this_boot(ctl)
        self._arm_payload(ctl)
        if setup:
            if splash.finish_setup(self.host, self.st):
                log.ok("marked this unit's out-of-box setup done, so its app "
                       "runs after this restart")
            else:
                log.warn("this unit would not take %s = True; the splash "
                         "screen at the end tries again" % splash.SETUP_DONE)
        since = time.time()
        if not self._restart(ctl):
            self.fail(
                "this unit would not restart on any route there is, so "
                "BIOS Lock cannot come off in hardware and nothing "
                "further can be written. The settings fix is written and "
                "verified - pull its power, plug it back in, and run this "
                "again.")
        if not self._back_up():
            self.fail(
                "the hub did not come back after the reboot. If a bootable USB "
                "stick is attached, take it out and start the unit again: this "
                "is the first boot with Secure Boot off, so a stick that was "
                "refused before now boots. The settings fix is written and "
                "verified - running this again carries on from the module "
                "rebuild.")
        # The same recovery as the first landing, because a reboot is not an
        # answer on its own: measured on K0005169, a reboot with the payload
        # stored ran nothing at all, and the run then waited 390 s on a unit
        # that had already said everything it was going to. `rebooted` keeps
        # it from restarting the unit again.
        self._wait_until_ready()
        try:
            got = self._await_root(ctl, since, rebooted=True)
        except JobError as e:
            # Not the end of this run: the NVRAM fix is written and verified
            # by here, and the CLI landing below is what follows a verdict.
            log.warn("after the reboot: %s" % e)
            got = None
        if not got:
            log.warn("the agent did not come back by itself after the reboot, "
                     "so the CLI lands one the way the first one was landed")
            self.st.set(payload_set=False)
            got = self.phase_root(ctl)
        self.st.set(facts=got, agent_pid=got.get("pid"),
                    agent_starts=got.get("starts"))
        log.ok("agent back after the reboot")
        self.clear_payload(ctl)
        if not ctl.alive():
            self.fail("clearing the payload took the agent with it. The NVRAM fix is "
                      "applied; run again to carry on.")
        facts = stage.bios_cntl(ctl)
        self.report_facts(facts)
        if facts.get("ble"):
            self.fail("BIOS Lock is still on in hardware after the reboot, so the BIOS "
                      "region cannot be written. The NVRAM fix is applied.")
        self.check_nvram_survived(ctl)
        return facts

    def check_nvram_survived(self, ctl):
        """After a reboot that followed an NVRAM write, is the fix still there?

        The firmware serves and writes variables from a copy of NVRAM taken at
        boot, so anything that makes it write one while the chip has been
        rewritten underneath it can put that whole copy back - erasing a store
        and rebuilding it from memory. Measured on K0008009 by a second audit
        pass: a verified `restore` plus one `BootNext` left 124017 bytes of the
        pre-restore settings back on the chip.

        Everything in this tool is now ordered so that cannot happen. This is
        the check that says so rather than assuming it, and it is the only
        thing that would catch it being reintroduced.
        """
        self.step("checking the fix is still on the chip after the restart")
        try:
            stage.stage_tools(ctl, self.opt.flashrom)
            data, _ = stage.read_flash(ctl, self.st.file("after-reboot.bin"),
                                       label="after-reboot")
            _, patch, _, _ = stage.compute_patch(
                data, self.opt.keep_bios_lock, self.opt.keep_pk,
                getattr(self, "wrote_prompt", False))
        except Exception as e:
            log.warn("could not read the chip back after the restart (%s), so "
                     "nothing here can say whether the fix survived it" % e)
            return None
        if not patch:
            log.ok("the settings fix is still on the chip, so the firmware did "
                   "not put an older copy of NVRAM back over it")
            return True
        log.fail("%d bytes the fix had already written are back to what they "
                 "were. The firmware has put its own copy of NVRAM back over "
                 "the chip, which it does when it is asked to write a variable "
                 "after this tool has rewritten the stores." % len(patch))
        self.fail(
            "the settings fix did not survive the restart. Nothing is damaged "
            "- run this again and it writes the fix once more. If it happens "
            "twice, send the debug log: something in this run wrote a boot "
            "variable between the flash write and the restart, which is the "
            "one thing that does this.")

    # ---- current CPU microcode -----------------------------------------
    def phase_microcode(self, ctl, facts):
        """Put Intel's current microcode for this CPU into the BIOS.

        The shipped BIOS carries revision 0xC2 from November 2017; Intel's
        current revision for the i3-6100U is 0xF0 from November 2021, and in
        between sit the full Spectre v2 mitigation, L1TF, MDS, TAA, SRBDS and a
        long list of errata.

        Written in two steps, because the two halves fail in completely
        different ways:

          1. the new blob goes into **erased** space in the microcode volume, so
             programming it needs no erase at all. Nothing reads it yet, so if
             it is wrong or half-written the board is exactly as it was.
          2. only once that has been read back does the FIT entry get repointed
             at it. That is 8 bytes, but it needs its 4 KB block erased, and for
             the moment the block is erased there is no FIT on the chip - so it
             happens last, it happens once, and if it does not verify the unit
             is not restarted.

        The FIT shares its 4 KB block with the first 3 KB of the old blob, so
        that gets erased with it and put straight back from the image - which is
        why the block is written from the flash as it was read seconds earlier
        rather than from anything assembled. Either way, a board with no valid
        FIT loads the microcode in its own ROM and starts.
        """
        from . import microcode as mc

        self.step("CPU microcode")
        try:
            blob, info = mc.read_blob(blobs.path(MICROCODE_BLOB))
        except (mc.MicrocodeError, OSError) as e:
            log.warn("no usable microcode in this build (%s); leaving it alone" % e)
            return True

        data, _ = stage.read_flash(ctl, self.st.file("before-ucode.bin"),
                                   label="before-ucode")
        try:
            img, plan = mc.apply(data, blob, info)
        except mc.AlreadyCurrent as e:
            log.ok(str(e))
            self.st.done("microcode")
            return True
        except mc.MicrocodeError as e:
            # A chip this tool cannot read a startup table on, when this
            # unit's own backup has one, is a damaged chip - almost always
            # a block this tool erased and did not finish writing. That used
            # to print one warning and carry on to PROCESS DONE.
            if "FIT" in str(e) and self._backup_has_fit():
                self.mark_unsafe(
                    "this unit's firmware startup table cannot be read off "
                    "the chip, and its own backup has one - so the block that "
                    "holds it is erased or half written (%s)" % e)
                self.fail(
                    "the firmware startup table is not on this chip and this "
                    "unit's backup has one, so that block is half written. DO "
                    "NOT RESTART THIS UNIT. `dolby-liberace restore %s` writes "
                    "the BIOS region back from its own backup, which mends it."
                    % self.host)
            log.warn("not updating the microcode: %s" % e)
            return True

        mc.report(plan)
        path = self.st.file("%s-ucode.bin" % (self.st.get("serial") or "hub"))
        with open(path, "wb") as f:
            f.write(img)
        self.st.set(ucode_image=path, ucode_rev=plan["new"]["rev"])

        if not self.ask("put microcode revision %#06x into the BIOS of %s?"
                        % (plan["new"]["rev"], self.host)):
            log.info("leaving the microcode alone")
            return True

        # ---- step 1: the blob, into blank space, nothing pointing at it ----
        blob_lo = plan["blob_at"]
        blob_hi = (blob_lo + len(blob) + mc.BLOCK - 1) // mc.BLOCK * mc.BLOCK
        staged = bytearray(data)
        staged[blob_lo:blob_lo + len(blob)] = blob
        staged = bytes(staged)

        self.step("writing the microcode itself into blank space")
        out = stage.write_region(ctl, staged, "ucode_blob", blob_lo, blob_hi - 1)
        for line in out.strip().splitlines()[-8:]:
            log.info(line)

        back, _ = stage.read_flash(ctl, self.st.file("after-ucode-blob.bin"),
                                   label="after-blob")
        if back[blob_lo:blob_lo + len(blob)] != blob:
            bad = sum(1 for i in range(len(blob)) if back[blob_lo + i] != blob[i])
            log.fail("%d bytes of the new microcode did not take" % bad)
            log.warn("nothing points at it, so this unit is exactly as it was and is "
                     "safe to restart; run again to try the microcode once more")
            return True
        log.ok("the new microcode is on the chip at %#09x and matches byte for byte"
               % blob_lo)

        # ---- step 2: the 8 bytes that make the CPU use it ------------------
        self.step("pointing the firmware's table at it")
        entry_lo = plan["entry_at"] // mc.BLOCK * mc.BLOCK
        # Kept before the erase, under a name `prune_images` does not touch.
        # That block is not only the firmware's startup table: it holds the
        # microcode volume's own header and the first 3 KB of the old blob,
        # and a later run used to try to find the table by parsing a chip
        # whose copy of it had just been erased - which cannot work, so it
        # warned, skipped the microcode and said PROCESS DONE.
        blockfile = self.st.file("ucode-fit.blk")
        with open(blockfile, "wb") as f:
            f.write(img[entry_lo:entry_lo + mc.BLOCK])
        self.mark_unsafe(
            "the 4 KB block holding this unit's firmware startup table "
            "(%#x) is being erased and rewritten. Until it verifies, that "
            "block holds no startup table and no microcode volume header."
            % entry_lo,
            pending_block={"file": blockfile, "offset": entry_lo})
        for attempt in range(1, 4):
            out = stage.write_region(ctl, img, "ucode_fit", entry_lo,
                                     entry_lo + mc.BLOCK - 1)
            for line in out.strip().splitlines()[-8:]:
                log.info(line)
            chip, _ = stage.read_flash(ctl, self.st.file("after-ucode.bin"),
                                       label="after-fit")
            if chip[entry_lo:entry_lo + mc.BLOCK] == img[entry_lo:entry_lo + mc.BLOCK]:
                break
            bad = sum(1 for i in range(entry_lo, entry_lo + mc.BLOCK)
                      if chip[i] != img[i])
            log.warn("the table's block does not match yet (%d bytes), writing it again "
                     "(try %d of 3)" % (bad, attempt))
        else:
            self.fail(
                "the block holding the firmware's startup table did not take "
                "after three tries, so DO NOT RESTART THIS UNIT yet. The 4 KB "
                "that belong there are kept at %s and running the same command "
                "again writes them from that file before it does anything "
                "else. Everything else about the unit is already applied and "
                "verified." % blockfile)

        got = [d for d in mc.describe(chip)
               if d["update"] and d["update"]["sig"] == info["sig"]]
        if not got or got[0]["update"]["rev"] != info["rev"]:
            self.fail(
                "the startup table verified but does not describe the new microcode, "
                "which should be impossible. DO NOT RESTART THIS UNIT; run the same "
                "command again.")
        log.ok("the firmware's table now points at revision %#06x (%s), verified on the "
               "chip" % (got[0]["update"]["rev"], got[0]["update"]["date"]))
        self.mark_safe()
        self.st.done("microcode")
        return True

    def _backup_has_fit(self):
        """Does this unit's own kept flash carry a firmware startup table?"""
        from . import microcode as mc
        path = self.st.get("backup")
        if not path or not os.path.exists(path):
            return False
        try:
            with open(path, "rb") as f:
                mc.fit_offset(f.read())
            return True
        except Exception:
            return False

    # The settings that decide whether this unit's browser draws anything.
    # Spelled the way the hub spells them - every parameter object publishes
    # its own name, and `set_value` looks it up there, so a firmware that
    # renames one still gets written correctly.
    SETUP_DONE = "Device.SetupCompleted"
    APP_URL = "Dvms.HubApp.Url"
    OOB_PARAM = "Dvms.HubApp.OobUrl"

    def _make_it_draw(self, ctl):
        """Give a browser with no page something to draw, and take it back after.

        A renderer command prefix needs a renderer, and a renderer needs a page.
        On a unit whose setup was never completed the hub runs no app at all
        (`Device.App.Status` NOT_APPLICABLE), so CEF holds no browser however
        long anybody waits - the state the hub's own log calls "No apps to load
        for OOB".

        Telling it setup is done and pointing its app at a page this tool serves
        turns that into a page, a renderer, and the payload running. The unit
        that works does exactly this by itself, except that its app URL is a
        Dolby domain that no longer resolves - so it draws an error page, which
        is just as good a renderer.

        No flag: these hubs are being repurposed, their Dolby settings are
        disposable, and a cure hidden behind an option leaves people stuck.
        Everything changed here is put back afterwards, and nothing here
        touches the flash.
        """
        url = "http://%s:%d/oob" % (ctl.advertise, ctl.port)
        log.info("the hub's browser has no page open, so it has nothing to draw "
                 "and nothing to run the payload")
        seen = {}
        # The channel is served by the same process as the GUI, so it is down
        # for a few seconds every time the browser restarts - and this is
        # called right after a CLI session, which is what restarts it. One
        # refusal used to end this step on the unit it exists for.
        if not dapi.reachable(self.host, timeout=3.0):
            log.info("its control channel is not answering yet - it restarts "
                     "with the GUI, so waiting for it")
            dapi.wait_reachable(self.host, timeout=self.REFUSED_GRACE)
        # One connection for the lot: the hub sends its whole object model on
        # every new one, and this used to make eight.
        chan = dapi.Session(self.host, timeout=20.0)
        try:
            for name in (self.SETUP_DONE, "Device.App.Status", "Device.WAEVersion",
                         "Features.OperationMode", self.APP_URL):
                seen[name] = chan.value(name)
        except Exception as e:
            log.warn("could not read the hub's app settings: %s" % e)
            chan.close()
            return
        log.info("setup completed %r, app status %r, web engine %r"
                 % (seen.get(self.SETUP_DONE), seen.get("Device.App.Status"),
                    seen.get("Device.WAEVersion")))

        changes = []
        if seen.get(self.SETUP_DONE) in (False, "false", "False", 0, "0"):
            log.info("this unit's out-of-box setup was never completed, which is "
                     "why it runs no app and draws nothing")
            changes.append((self.SETUP_DONE, True))
        changes.append((self.APP_URL, url))
        changes.append((self.OOB_PARAM, url))

        was = dict(self.st.get("drew_was") or {})
        for name, value in changes:
            try:
                before = was.get(name, chan.value(name))
                chan.set_value(name, value)
                # recorded only now: a setting the hub refused was never
                # changed, and putting back what was never taken is a write
                # that can only do harm
                was[name] = before
                self.st.set(drew=True, drew_was=was)
                log.ok("set %s to %r (it was %r)" % (name, value, before))
            except Exception as e:
                log.warn("could not set %s: %s" % (name, e))

        # Setting the URL is enough on its own: the launcher's own retry loop
        # picks it up, and it restarts the browser by itself about five
        # seconds after the switch file changes (measured on both firmware
        # generations in their own logs).
        #
        # `startWale` and `restartWale` are NOT the same call on WAE 67, and
        # asking for both gave K0005169 two browsers in the same second, a
        # debugging port one of them could not bind, and a reload loop that
        # went round 29 times. So: at most one restart, and only when there is
        # no browser to take the URL.
        for method, args in (("setUrl", [url]), ("setOobUrl", [url])):
            try:
                chan.call("appManager", method, args)
                log.debug("called appManager.%s" % method)
            except Exception as e:
                log.debug("appManager.%s: %s" % (method, e))
        if control.browser_answers(self.host, CDP_PORT):
            log.info("its browser is already running, so it is left alone to "
                     "take the URL - two of them fight over the debugging port")
        else:
            try:
                chan.call("appManager", "restartWale", None)
                log.debug("called appManager.restartWale")
            except Exception as e:
                log.debug("appManager.restartWale: %s" % e)
        chan.close()
        log.ok("pointed its app at %s; the page reports back what loaded it, "
               "so we see whether anything is really rendering it" % url)

    def _put_settings_back(self):
        """Undo what `_make_it_draw` changed, because it is free to.

        Not because it matters: these units are being repurposed and their
        Dolby configuration goes away with the next operating system. So a
        failure here is a debug line, not a warning.
        """
        was = self.st.get("drew_was") or {}
        if not self.st.get("drew") or not was:
            return
        # The splash screen is these same settings, set on purpose and meant
        # to stay, so a run that has just set one does not put the old values
        # back over it. Keyed on this run having set it: a unit that was
        # already showing a splash has that URL as the value to restore, and
        # the state flag alone left a failed run pointing the unit at a page
        # this tool had stopped serving.
        if getattr(self, "splashed", False):
            self.st.set(drew=False, drew_was={})
            return
        # One cheap probe before a dozen 20-second ones. A run that ends by
        # restarting the unit into a USB installer leaves nothing listening
        # here, and this used to spend a `dapi.Session` per setting - each of
        # which reopens and retries once - on a unit that will never answer.
        if not dapi.reachable(self.host, timeout=3.0):
            log.debug("the unit's control channel has gone, so its app settings "
                      "are left as this tool set them; harmless on a unit that "
                      "is booting something else")
            return
        left = {}
        chan = dapi.Session(self.host, timeout=20.0)
        for name, value in was.items():
            try:
                chan.set_value(name, "" if value is None else value)
            except Exception as e:
                left[name] = value
                log.debug("left %s as this tool set it (%s); harmless on a unit "
                          "that is about to boot something else" % (name, e))
        chan.close()
        self.st.set(drew=bool(left), drew_was=left)
        if not left:
            log.info("put the hub's app settings back to what they were")

    # ---- the control channel, when it goes away mid-run ------------------
    # How long to give core_services after it has been asked to come back.
    CHANNEL_REVIVE_WAIT = 60

    def _revive_channel(self, ctl, wait=None):
        """Get the unit's control channel answering again, with root in hand.

        Everything a run does at the end goes through that channel - the mark a
        later scan reads, the splash screen, and putting the unit's log
        settings back - and a run holds root for its whole length. So when the
        channel is refused, the unit can be asked what happened to it instead
        of the run shrugging and reporting three things it could not do.

        Measured on K0005169 on 2026-12-09: the channel answered at 354.1 s and
        was refused from 553.5 s to the end of the run, while the agent
        answered every job put to it. The mark, the splash screen and the log
        settings were all lost, 150 s were spent waiting for a channel that was
        never coming, and nothing in that run ever looked at the one thing that
        could have said why.

        Two cures, in order of how little they disturb the unit:

          * `core_services` is not running at all - start it, which is exactly
            what its own init script's `start` does;
          * it is running and listening on 127.0.0.1 only - put a relay on the
            unit's own address, which can only bind when nothing is serving
            that address already.

        Returns True when the channel answers afterwards.
        """
        # Not `reachable`: that is a TCP connect, and a socket that accepts is
        # not a channel that serves. Measured on K0008009 on 2026-12-09 - two
        # seconds after core_services was back, the connect succeeded and the
        # very next setParameter was refused, so the mark was lost on a unit
        # whose channel this had just called fine.
        if dapi.answers(self.host):
            return True
        if ctl is None:
            return False
        wait = self.CHANNEL_REVIVE_WAIT if wait is None else wait
        log.warn("the unit's control channel is not answering - asking the "
                 "unit itself what happened to it, which is what root is for")
        try:
            seen = ctl.sh(
                "P=`ps 2>/dev/null | grep -c '[c]ore_services'`; "
                "L=`netstat -ln 2>/dev/null | grep -c ':%d'`; "
                "S=no; [ -x %s ] && S=yes; "
                "echo DVHCHAN core_services=$P listening=$L script=$S; "
                "netstat -ln 2>/dev/null | grep ':%d'"
                % (dapi.PORT_WSS, CORE_INIT, dapi.PORT_WSS),
                timeout=90, check=False)
        except Exception as e:
            log.debug("could not ask the unit about its control channel: %s" % e)
            return False
        running = listening = None
        for line in seen.strip().splitlines():
            line = line.strip()
            if line.startswith("DVHCHAN "):
                got = dict(p.split("=", 1) for p in line.split()[1:] if "=" in p)
                running = got.get("core_services")
                listening = got.get("listening")
            elif line:
                log.info("  %s" % line)
        log.info("core_services processes %s, sockets on tcp/%d %s"
                 % (running or "?", dapi.PORT_WSS, listening or "?"))

        if running == "0":
            log.warn("core_services is not running on this unit, which is why "
                     "nothing answers tcp/%d. Starting it, which is what its "
                     "own init script does." % dapi.PORT_WSS)
            # The unit's own init script, and only its `start` case: that
            # one is `/usr/bin/core_services &`, where `restart` runs a
            # `cleanup` which flushes VLANs and `ip rule`s - not a thing to do
            # to somebody's unit in the middle of a run. Falling back to the
            # binary for a firmware that keeps the script somewhere else.
            ctl.sh("if [ -x %s ]; then %s start >/dev/null 2>&1 & "
                   "elif [ -x %s ]; then setsid %s >/dev/null 2>&1 & fi"
                   % (CORE_INIT, CORE_INIT, CORE_BIN, CORE_BIN),
                   timeout=60, check=False)
            if dapi.wait_usable(self.host, timeout=wait):
                log.ok("the control channel is answering again")
                return True
            log.warn("core_services was started and the channel still does not "
                     "answer")

        if dapi.answers(self.host):
            return True
        return self._relay_channel(ctl, wait=wait)

    def _relay_channel(self, ctl, wait=30):
        """Forward the unit's own address to its loopback control channel.

        For the firmware that serves that channel on 127.0.0.1 only. The bind
        can only succeed when nothing is already serving the unit's address on
        that port, so this cannot displace a working channel - it can only add
        one where there was none.
        """
        try:
            stage.stage_helper(ctl, "relay.py")
            out = ctl.sh(
                "%s %s/relay.py %s %d >/tmp/.dvh-relay.log 2>&1 & echo $! > %s; "
                "sleep 2; cat /tmp/.dvh-relay.log"
                % (ctl.python, stage.HUB_DIR, self.host, dapi.PORT_WSS,
                   RELAY_PIDFILE), timeout=90, check=False)
        except Exception as e:
            log.debug("could not start the relay: %s" % e)
            return False
        for line in out.strip().splitlines():
            log.debug("relay: %s" % line.strip())
        if "not relaying" in out:
            log.info("something is already serving tcp/%d on this unit's own "
                     "address, so the channel is being refused for a reason a "
                     "relay cannot mend" % dapi.PORT_WSS)
            return False
        if dapi.wait_usable(self.host, timeout=wait):
            log.ok("the control channel is reachable again, through the unit's "
                   "own loopback - so core_services was serving it to the unit "
                   "and not to the network")
            self.relayed = True
            return True
        log.warn("the relay did not make the control channel reachable either")
        return False

    def _stop_relay(self, ctl):
        """Take the relay away again, if this run started one."""
        if not getattr(self, "relayed", False) or ctl is None:
            return
        try:
            ctl.sh("kill `cat %s 2>/dev/null` 2>/dev/null; rm -f %s"
                   % (RELAY_PIDFILE, RELAY_PIDFILE), timeout=60, check=False)
        except Exception as e:
            log.debug("could not stop the relay: %s" % e)
        self.relayed = False
        return True
        # whether asking this unit to restart actually restarts it. None until
        # one has been asked for; False turns the shell's quick ladder back
        # into the full one, because the quick one is only justified while
        # restarting is the cheaper cure.
        self.restart_works = None

    # ---- tidying up -----------------------------------------------------
    def clear_payload(self, ctl):
        """Take the payload away through the agent, the only reliable way.

        `devtools clr-cmdline-switch` reports success but leaves
        /usr/dolby/data/poweruser/flag_devtools exactly as it was, so the
        browser goes on spawning renderers through it and the agent keeps coming
        back. With root the file is simply removed, and the GUI is restarted so
        the running browser drops the command line it was started with - which
        is also what closes the remote debugging port.
        """
        flag = self.flag_path
        # What the file HOLDS, not whether it exists. Since the payload is
        # emptied rather than deleted - which is what keeps WAE 67's launcher
        # happy - the file is there after the first clear on every run, so
        # `test -f` answered yes about a file holding one space and this
        # restarted the hub's GUI for nothing on every run after the first.
        held = ctl.sh("cat %s 2>/dev/null" % flag, check=False)
        existed = control.looks_like_payload(held)
        if self.opt.keep_cdp:
            ctl.sh("printf '%%s' '%s' > %s" % (control.plain_switches(CDP_PORT), flag))
            log.ok("left the remote debugging port set, payload gone")
        elif existed:
            # Emptied, not deleted. On WAE 67 the launcher stats this file to
            # decide whether its two servers listen on every interface or on
            # localhost only, so deleting it takes the control channel off the
            # network - and with it the mark, the splash screen and the unit's
            # own log. Measured on K0005169 on 2026-12-09: the channel answered
            # the uptime at 354 s, this ran at about 370 s, and every use of it
            # from 553 s to the end of that run was refused.
            #
            # A file holding one space is inert: `wal-e` never parses a switch
            # file that does not contain `remote-debugging-port`, so the
            # browser gets nothing of ours and the debugging port still closes.
            # The one visible effect is that X starts with a mouse cursor,
            # which is what that same test decides.
            ctl.sh("printf '%%s' '%s' > %s" % (control.CLEAR, flag))
        left = ctl.sh("cat %s 2>/dev/null" % flag, check=False).strip()
        if control.looks_like_payload(left):
            log.warn("the payload is still in %s" % flag)
            return False
        log.ok("payload removed from %s" % flag if existed else "no payload file to remove")
        stale = identify.tcp_open(self.host, CDP_PORT)
        if not existed and not stale:
            log.ok("the browser has no switches of ours")
            self.st.set(payload_set=False)
            return True
        if self.opt.no_gui_restart:
            log.warn("not restarting the GUI, so the browser keeps the command line it "
                     "has until the hub next boots")
            self.st.set(payload_set=False)
            return True
        out = ctl.sh("/etc/init.d/vh-gui restart >/tmp/.dvh-gui.log 2>&1 </dev/null; "
                     "cat /tmp/.dvh-gui.log; rm -f /tmp/.dvh-gui.log",
                     timeout=180, check=False)
        log.debug("vh-gui restart: %s" % out.strip().replace("\n", " | "))
        self.st.set(payload_set=False)
        # the debugging port closing is the proof that the browser came back
        # without our command line
        for _ in range(10):
            time.sleep(2)
            if identify.tcp_open(self.host, CDP_PORT, timeout=1.5) == bool(self.opt.keep_cdp):
                log.ok("GUI restarted; the debugging port is %s, as asked"
                       % ("open" if self.opt.keep_cdp else "closed"))
                return True
        log.warn("the GUI restarted but tcp/%d is still %s"
                 % (CDP_PORT, "closed" if self.opt.keep_cdp else "open"))
        return True

    def phase_finish(self, ctl, reboot=False, leave_splash=None):
        """Leave the hub tidy: our files gone, the agent stopped.

        `leave_splash` has three states, and the default is the quiet one:

            None    leave whatever picture this unit has exactly as it is
            True    put this tool's picture there - only an unlock does this
            False   take it away - only a restore does this

        It used to default to True, so every command that needs root -
        `stockcheck`, `sh`, `bootorder`, `board`, `microcode` - installed the
        splash screen and repointed the unit's app at it as a side effect.
        `stockcheck` is documented as writing nothing, and a command that
        reports what state a unit is in must not change what it shows.
        """
        self.step("tidying up")
        self.finished = True
        if self.opt.keep_payload:
            # `--keep-payload` is documented as leaving it in place so the
            # agent comes back by itself after the reboot. This cleared it
            # first, every time, so the flag did the opposite of its help.
            log.info("leaving the payload in place, as asked, so the agent "
                     "comes back by itself after the next restart")
        else:
            self.clear_payload(ctl)
        # Last, with the payload gone and every written byte already verified.
        # Guarded inside: a unit that is unlocked but still shows Dolby's
        # screen is a disappointment, not a failed run.
        if leave_splash is True:
            heard = ((lambda: self.hub_lines)
                     if getattr(self, "_hublog", None) is not None else None)
            self.splashed = bool(splash.leave(ctl, self.host, self.st,
                                              revive=self._revive_channel,
                                              hub_lines=heard))
            self.st.set(splash=self.splashed)
        elif leave_splash is False:
            splash.take_away(ctl, self.host, self.st)
            self.splashed = False
            self.st.set(splash=self.splashed)
        self._stop_relay(ctl)
        if reboot:
            if not getattr(self, "armed_usb_boot", False):
                self.pin_this_boot(ctl)
            ctl.sh("rm -rf %s %s" % (stage.HUB_DIR, " ".join(HUB_LEFTOVERS)),
                   timeout=60, check=False)
            log.ok("removed our files from the hub")
            self.step("rebooting so the firmware picks up the new settings")
            if not self._restart(ctl):
                log.warn("this unit would not restart on any route there "
                         "is, so it is still running with the settings it "
                         "had. Everything is written and verified; restart "
                         "it by hand for the firmware to pick it up.")
                self.st.done("finish")
                return
            # A run that has just armed a one-shot removable boot has told the
            # firmware to try a USB stick on exactly this restart. If there is
            # a bootable one attached - which is the whole reason anybody asks
            # for that - the unit boots it and Dolby OS does not come back, so
            # waiting 420 s for tcp/22 and then warning about it describes a
            # success as a failure. Reported on a friend's unit, 2026-12-09:
            # the BIOS was written and verified, the unit rebooted into a
            # CachyOS installer, and the run sat there looking stuck.
            if getattr(self, "armed_usb_boot", False):
                went = wait_until_down(self.host)
                log.ok("the unit is restarting into whatever bootable USB stick "
                       "is attached, which is what the boot order was set for"
                       if went else
                       "the unit was asked to restart into a USB stick")
                log.info("so it will NOT come back on tcp/22 as Dolby OS, and "
                         "this run does not wait for it to. Everything is "
                         "written and read back already.")
                log.info("take the stick out and restart it to get Dolby OS "
                         "back; the splash screen comes up by itself on that "
                         "boot.")
                self.st.done("finish")
                return
            if self._back_up():
                log.ok("the hub is back up")
            # After the reboot, not before: the page is only in front of the
            # launcher's own screen once the browser it is told to raise has
            # settled, and this reboot throws away any raise done earlier.
            if leave_splash is True and self.st.get("splash"):
                splash.bring_forward(self.host)
            self.st.done("finish")
            return
        if leave_splash is True and self.st.get("splash"):
            splash.bring_forward(self.host)
        # The agent may be running from the Python this tool unpacked into the
        # unit's tmpfs, so that tree cannot go in the list the agent removes
        # before it exits - it would be deleting the interpreter under itself.
        # A detached shell outlives it and takes the tree away a moment later.
        # The runs that reboot need none of this: a reboot empties /tmp.
        ctl.sh("(sleep 3; rm -rf %s %s %s.new) >/dev/null 2>&1 &"
               % (control.PY_DIR, control.PY_LOCK, control.PY_DIR),
               timeout=30, check=False)
        res = ctl.stop_agent(rm=(stage.HUB_DIR,) + HUB_LEFTOVERS)
        if res and res.get("ok"):
            log.ok("agent removed %d of our files and stopped" % len(res.get("removed", [])))
        else:
            log.warn("the agent did not confirm it stopped; it exits on its own at the "
                     "next reboot, and with the payload gone it does not come back")
        self.st.done("finish")

    # ---- getting to root ------------------------------------------------
    def root(self, ctl):
        """An agent running as root on the hub, and BIOS_CNTL read through it."""
        if self.usable_agent(ctl):
            log.ok("an agent is already running on the hub")
            self._orphan_agent(ctl)
        else:
            self.phase_root(ctl)
        # BIOS_CNTL can only be read through the staged C helper, so put it
        # there before anything looks at the lock bits
        self._note_path_proven()
        self.check_agent_is_this_unit(ctl)
        facts = stage.bios_cntl(ctl)
        self.st.set(facts=facts)
        self.facts = facts
        self.report_facts(facts)
        return facts

    def check_agent_is_this_unit(self, ctl):
        """Is the agent answering us the one on the unit this run is about?

        `/a` hands this run's id to anything that fetches it, and nothing
        compared what the agent says it is with what was identified. A unit
        left armed by an aborted run fetches and starts an agent the moment
        the next run opens that port, whichever unit that run is for - and the
        run then reads and writes one unit while talking to another's CLI. The
        agent reports the serial out of the unit's own `.client.json`.
        """
        told = (ctl.facts or {}).get("serial")
        want = self.st.get("serial")
        if not told or not want:
            return None
        if identify.serial_id(told) == identify.serial_id(want):
            return True
        log.fail("the agent that answered says it is on %s, and this run is "
                 "about %s" % (told, want))
        self.fail(
            "the agent answering this run is on a different unit. That happens "
            "when another unit is still armed from a run that was stopped: it "
            "fetches the agent as soon as this computer opens the port. Clear "
            "that unit first - `dolby-liberace peek <its address>` does it "
            "without root - or run this again once it has restarted. Nothing "
            "has been written.")

    # ---- the whole thing ------------------------------------------------
    def hub_log(self):
        """The unit's own log for the length of a run, if it was asked for.

        Its lines go into the debug log beside everything else, in order, so
        one file holds both halves of the story: what this tool did and what
        the unit thought of it.
        """
        if not self.opt.syslog:
            return contextlib.nullcontext()
        # Kept as well as logged, so a run that gives up can read back the
        # lines that say why instead of leaving them in a 200 KB file.
        self.hub_lines = []
        self._hublog = syslog.Capture(self.host, on_line=self._hub_line)
        return self._hublog

    def _back_up(self, timeout=420):
        """Wait for the unit to come back, and put its log settings back.

        A reboot takes the log levels with it - measured on K0005169, whose
        modules all announced INFO again when it came back - so everything
        this tool does after a restart was happening with the one witness to
        why turned off. Every wait for a reboot in a run goes through here.
        """
        got = wait_for_reboot(self.host, timeout=timeout)
        if got:
            # The firmware has re-read NVRAM off the chip, so its copy and the
            # flash agree again and variables are safe to write.
            self.nvram_written = False
        if getattr(self, "_hublog", None) is not None:
            try:
                self._hublog.rearm()
            except Exception as e:
                log.debug("could not put the unit's log settings back: %s" % e)
        return got

    def _hub_line(self, line):
        """One line of the unit's own log: into the run's log, and kept."""
        self.hub_lines.append(line)
        log.debug("hub: %s" % line)

    def unlock(self):
        # The app settings this run may change to make the unit's browser draw
        # are put back by `control()`, which every command that takes root goes
        # through - a failed run is when that matters most.
        with self.hub_log():
            return self._unlock()

    def tidy_after(self, ctl, e=None):
        """Leave the unit tidy when a run stops for a reason it did not plan.

        A `FixError` out of the patcher is not a `JobError`, so nothing used
        to call `phase_finish`: a firmware this build cannot patch was left
        with a root agent polling this computer for half an hour and 2.5 MB of
        staged tools on its own storage, from a run that wrote nothing. So did
        `--no-write`, and so did a refused question.

        The one state where tidying up is wrong is a write that is half done -
        the agent is what the next run finishes it with - and that says so for
        itself.
        """
        if self.unsafe:
            log.warn("not tidying up: this unit has a write half done, and the "
                     "agent is what the next run finishes it with")
            return
        if e is not None:
            log.debug("tidying up after %s: %s" % (e.__class__.__name__, e))
        try:
            self.phase_finish(ctl)
        except Exception as e2:
            log.debug("could not tidy up: %s" % e2)

    def _unlock(self):
        self.warn_if_it_cannot_write()
        # No warning about USB sticks here. Every restart a run makes is now
        # pinned to the entry the unit is running from, and the one-shot that
        # points at removable media is armed last, after which this run does
        # not restart the unit at all - so there is no boot during a run for a
        # stick to win. The places that cannot pin a restart say so themselves,
        # where it means something.
        self.identify()
        reboot = False
        done = False
        with self.control() as ctl:
            facts = self.root(ctl)
            if not self.finish_pending_write(ctl):
                self.fail(
                    "this unit still has a write half done and this run could "
                    "not finish it. Do not restart it. Send the debug log.")
            # Before anything is read or written. This run restarts the unit
            # once in the middle and that is the first boot with Secure Boot
            # off, so an attached stick can win it - but a boot variable may
            # only be written while the chip and the firmware's own copy of
            # NVRAM still agree, which is now and not after `phase_write`.
            if facts.get("ble"):
                self.pin_this_boot(ctl)
            data = self.phase_backup(ctl)
            append = can_append(facts, self.opt.writer)
            img, patch = self.phase_patch(data, append)
            if not append:
                log.info("the %d s setup prompt is a new NVRAM entry, which the "
                         "firmware's own write window cannot take; it goes on "
                         "after the restart, once BIOS Lock is off"
                         % biosfix.SETUP_PROMPT_SECONDS)
            if self.opt.no_write:
                self.step("stopping before the write")
                log.info("patched image: %s" % self.st.get("patched"))
                # The control block tidies up on the way out, so a run asked
                # to write nothing leaves nothing - it used to return from in
                # here with a root agent polling for half an hour and the
                # staged tools on the unit's own storage.
                return True

            done = self.phase_write(ctl, img, patch, facts)
            if not done:
                # The run stops here and says to run it again, which is right -
                # but it used to stop without tidying up at all, leaving the
                # agent polling, 2.5 MB of staged tools on the unit and the
                # browser holding whatever it had. Nothing below this is safe
                # to do on a half-written unit; clearing up after ourselves is.
                log.warn("stopping here with the unit tidied up; running the "
                         "same command again carries on from what did take")
                self.phase_finish(ctl)
                return False

            # Both the DXE rebuild and the microcode update need flashrom, and
            # flashrom needs the lock off in hardware - so the one reboot that
            # costs happens here and they share it.
            #
            # The boot order needs it too, for a different reason: arming the
            # USB one-shot is three variable writes, and a variable written
            # while the chip and the firmware's copy of NVRAM disagree makes
            # the firmware put its copy back over the fix that was just
            # verified. `--mode nvram --no-microcode` used to do exactly that.
            wants = []
            if self.opt.mode == "full":
                wants.append("the firmware")
            if self.opt.microcode:
                wants.append("the microcode")
            if self.opt.boot_order and getattr(self, "nvram_written", False):
                wants.append("the boot order")
            if done and wants:
                facts = self.unlock_hardware(ctl, facts, " and ".join(wants))

            if done and not append:
                done = self.phase_setup_prompt(ctl, facts)

            if done and self.opt.mode == "full":
                # "skipped" is a full mode this board cannot have, not a
                # failure: the NVRAM fix is already written and verified, and
                # everything after this - the microcode, the boot order, the
                # tidy-up, the mark - is still worth doing.
                got = self.phase_full(ctl, facts)
                done = bool(got)

            if done and self.opt.microcode:
                done = self.phase_microcode(ctl, facts)

            if done and getattr(self, "nvram_written", False):
                facts = self.unlock_hardware(
                    ctl, facts, "the boot order" if self.opt.boot_order
                    else "anything else")

            if done and self.opt.boot_order:
                # A convenience, and the last thing that happens: everything
                # that matters is already written and verified, so nothing it
                # can do is worth failing the run over. Attaching a display and
                # pressing F11 does the same job.
                from . import bootorder
                try:
                    if getattr(self, "nvram_written", False):
                        # Everything above should have restarted the unit by
                        # now; if something skipped it, three variable writes
                        # here would undo the fix. Say so rather than do it.
                        raise JobError(
                            "the unit has not restarted since its NVRAM was "
                            "written, and arming a USB boot writes three "
                            "variables - which would make the firmware put its "
                            "own older copy of NVRAM back. Restart it and run "
                            "`dolby-liberace bootorder usb-first %s`"
                            % self.host)
                    # Remembered for the restart below, which is the one this
                    # run must not expect the unit back from.
                    self.armed_usb_boot = bool(
                        bootorder.make_removable_first(ctl, self.st))
                except Exception as e:
                    log.warn("the boot order was left alone (%s). The unit boots as it "
                             "did before; everything else is applied." % e)

            # a unit that arrived with BIOS Lock on is still locked in hardware
            # until it restarts, and the next thing anyone does with it is boot
            # an installer, so reboot it rather than leave that to be remembered
            reboot = (self.opt.reboot if self.opt.reboot is not None
                      else bool(done and facts.get("ble")))
            # Before the reboot, not after it. Everything is written and
            # verified by here, and the channel this is written over is the
            # one that takes minutes to come back: a unit that arrived with
            # BIOS Lock on - which is every unit this tool is for - gets
            # restarted at the end, and the mark was then written into a
            # refused connection and lost on every single one of them.
            #
            # And not at all on a unit where part of the fix could not be
            # reached: a unit that says it was unlocked and is not is worse
            # than one that says nothing.
            if done and not self.st.get("fix_missing"):
                self.mark_unlocked(ctl)
            if done and not self.opt.keep_agent:
                self.phase_finish(ctl, reboot=reboot, leave_splash=True)
            elif done:
                log.info("leaving the agent running")

        if done:
            self.step("done")
            # "after the next boot" is only true while the hardware still has
            # BIOS Lock latched. Once this run has restarted it - which full
            # mode and the microcode both need - the unit is already running
            # with the fix, and saying otherwise sends people to reboot a box
            # that has nothing left to pick up.
            if self.st.get("fix_missing"):
                log.warn("part of the fix could not be reached on this "
                         "firmware (%s), so this unit is NOT unlocked and it "
                         "has not been marked as if it were"
                         % ", ".join(self.st.get("fix_missing")))
            elif facts.get("ble"):
                log.ok("no BIOS password, Secure Boot off, BIOS Lock off after the "
                       "next boot")
                if not reboot:
                    log.info("reboot it for the firmware to pick that up")
            else:
                log.ok("no BIOS password, Secure Boot off, BIOS Lock off, in effect now")
            if self.st.get("full_skipped"):
                log.info("the module rebuild was skipped on this unit, so the "
                         "setup password could come back if its coin cell ever "
                         "dies; everything else is applied")
            # What this run could not finish off the flash, gathered in one
            # place rather than left as two warnings hundreds of lines apart.
            # Both of these need the hub's control channel, and on K0005169 it
            # stopped answering part way through the run, so both were lost
            # and the ending said nothing about it.
            missed = []
            if getattr(self, "marked", None) is False:
                missed.append("it will not show as unlocked in a `scan`")
            if self.opt.boot_order and not getattr(self, "armed_usb_boot", False):
                missed.append("the next boot was not pointed at a USB stick, so "
                              "press F11 or attach a display to boot an installer")
            if self.st.get("splash") is False:
                missed.append("it comes up to Dolby's own screen, not this tool's")
            for line in missed:
                log.info("note: %s" % line)
            log.info("the unit's own untouched flash is kept at %s" % self.st.get("backup"))
            freed = 0 if self.unsafe else self.st.prune_images()
            if freed:
                log.debug("cleared %s of working copies" % log.human(freed))
            log.banner("PART DONE - THIS FIRMWARE NEEDS A LOOK"
                       if self.st.get("fix_missing")
                       else "PROCESS DONE - BIOS UNLOCKED"
                       if not facts.get("ble")
                       else "PROCESS DONE - BIOS UNLOCKED ON THE NEXT BOOT",
                       "%s  %s" % (self.host, self.st.get("serial") or ""))
            return True
        return False

    # ---- what a later scan can see --------------------------------------
    # How long to wait for the control channel before giving up on marking a
    # unit. core_services comes up minutes after tcp/22 does, and a run that
    # has just restarted the unit has nothing else left to do.
    MARK_WAIT = 150

    def mark_unlocked(self, ctl=None):
        """Record on the unit itself that this tool unlocked it.

        So a scan can tell a done unit from a stock one with no credentials
        and no shell session. Written last, when every byte is already
        verified, and a failure here never fails a run that worked.

        Whatever the field held is kept in this unit's state file, because
        `restore` puts back what was there rather than merely blanking it.
        """
        from .. import __version__
        text = "%s %s %s" % (dapi.MARK_PREFIX, time.strftime("%Y-%m-%d"),
                             __version__)
        # With root in hand there is no reason to write this into a refused
        # connection and call it a day: ask the unit what happened to its own
        # control channel first.
        self._revive_channel(ctl)
        was = dapi.read_mark(self.host)
        if was and not was.startswith(dapi.MARK_PREFIX):
            log.info("%s held %r before this; it is kept in this unit's state "
                     "file and `restore` puts it back"
                     % (dapi.MARK_FIELD, was[:60]))
            self.st.set(mark_was=was)
        got = dapi.write_mark(self.host, text, wait=self.MARK_WAIT)
        if got == text:
            log.ok("this unit now says so itself, so a scan sees it without "
                   "logging in")
            self.marked = True
        else:
            # Said out loud, not in the debug log. On K0005169 this was
            # refused, 150 s were spent waiting for a channel that never came
            # back, and the run then printed PROCESS DONE without ever
            # mentioning that the unit would not show as done in a scan.
            self.marked = False
            log.warn("this unit would not record that it was unlocked - its "
                     "control channel never answered. The unlock is applied "
                     "and verified; it just will not show as done in a scan.")
            log.debug("the unit did not take the mark (%r)" % got)

    def unmark(self, ctl=None):
        """Put that field back the way it was, for a unit going back to stock.

        A unit that says "unlocked" and is not is worse than one that says
        nothing, so this is part of a restore rather than a tidy-up.
        """
        self._revive_channel(ctl)
        was = self.st.get("mark_was") or ""
        got = dapi.write_mark(self.host, was, wait=self.MARK_WAIT)
        if (got or "") == (was or ""):
            log.ok("this unit no longer says it was unlocked")
        else:
            log.warn("this unit may still say it was unlocked (%s holds %r)"
                     % (dapi.MARK_FIELD, got))


    # ---- reboot ---------------------------------------------------------
    def reboot(self, attempts=2, use_agent=True):
        """Restart the unit, by whichever route is open.

        Worth having as a command of its own: a reboot clears the hub's shell
        slots immediately, which is the only cure for an epsh that has stopped
        serving sessions, and it is also what makes new BIOS settings take
        effect.

        The hub's own WebChannel is tried first because it needs no credentials
        and no shell session, so it works on exactly the unit that has stopped
        answering - which is when a reboot is wanted most.
        """
        self.identify()
        if self.refuse_restart():
            return False
        # Through `_restart`, which watches tcp/22 and falls through to the
        # agent and then to the unit's own local shell. This used to print
        # "the restart was accepted" and wait 420 s - on exactly the unit
        # somebody reaches for this command about, whose control channel takes
        # the call and does nothing.
        if use_agent:
            with self.control() as ctl:
                if self.usable_agent(ctl):
                    log.ok("an agent is running, so it can ask as well")
                    if self._restart(ctl):
                        return wait_for_reboot(self.host)
                    return False
                log.info("no agent is running, so the control channel and the "
                         "unit's own shell are what is left")
        if self._restart():
            return wait_for_reboot(self.host)
        log.info("neither the control channel nor the unit's local shell "
                 "restarted it, so the CLI is the last thing to try")

        self._wait_out_last_session()
        session = cli.Session(self.host, self.passwords()[0], attempts=attempts)
        session.on_close = lambda: self.st.set(cli_closed_at=time.time())
        with session.open():
            sess = session
            log.ok("logged into the CLI")
            sess.run("system reboot", sync=False)
            log.info("asked it to reboot")
        return wait_for_reboot(self.host)

    # ---- stock check and restore ---------------------------------------
    def stockcheck(self):
        """Report how stock this unit is, writing nothing to the flash."""
        with self.hub_log():
            return self._stockcheck()

    def _stockcheck(self):
        from . import restore
        self.identify()
        with self.control() as ctl:
            self.root(ctl)
            data = self.phase_backup(ctl)
            self.step("what state this unit is in")
            facts = restore.stock_facts(data)
            restore.print_stock_facts(facts, bios_cntl=self.facts.get("bios_cntl"))
            ref = self.st.get("backup")
            if ref and os.path.exists(ref):
                self.step("against the reference image")
                restore.report_diff(data, restore.load_reference(ref))
            if not self.opt.keep_agent:
                # No `leave_splash`: a command that reports what state a unit
                # is in must not change what it shows.
                self.phase_finish(ctl)
        self.st.set(stock_facts=facts)
        return facts

    def restore_stock(self, reference=None, reboot=True):
        """Erase and write the BIOS region back to a reference image."""
        with self.hub_log():
            return self._restore_stock(reference=reference, reboot=reboot)

    def _restore_stock(self, reference=None, reboot=True):
        from . import restore
        self.warn_if_it_cannot_write()
        self.identify()
        ref_path = reference or self.st.get("backup")
        if not ref_path or not os.path.exists(ref_path):
            # `phase_backup` looks beside the program and under the older
            # product name; this did not, so a lost state file or a changed
            # address meant "this unit has no backup kept yet" with the file
            # sitting there.
            name = self.st.get("serial") or ""
            found = state.existing_backup(name) if name else None
            if not found and name:
                asfound = os.path.join(state.backups_dir(),
                                       "%s-as-found.bin" % name)
                found = asfound if os.path.exists(asfound) else None
            if found:
                log.info("no reference was given and this unit's state file "
                         "names none, but its flash is kept at %s" % found)
            ref_path = found or ref_path
        if not ref_path:
            self.fail("no reference image: this unit has no backup kept yet, so there is "
                      "nothing to go back to")
        ref = restore.load_reference(ref_path)
        log.info("reference: %s (sha256 %s)" % (ref_path, stage.sha(ref)[:16]))
        with self.control() as ctl:
            facts = self.root(ctl)
            # A restore is what mends a half-written unit, so it does not
            # refuse to run on one - but a DXE or startup-table block that was
            # left half written is put back first, because the reference image
            # is about to go over the whole BIOS region anyway and a torn
            # volume underneath it is one less thing to reason about.
            self.finish_pending_write(ctl)
            data = self.phase_backup(ctl)

            # Before anything is written or restarted. This used to run after
            # the lock-clearing write and its reboot, so `restore --reference
            # wrongfile` on a stock unit wrote the NVRAM fix, rebooted, and
            # then said "Nothing has been written."
            self.check_reference_is_this_unit(data, ref, ref_path)
            if facts.get("ble"):
                # flashrom cannot write the BIOS region while BIOS Lock is on,
                # and a restore puts the lock back - so a unit restored once and
                # rebooted cannot be restored again until it is unlocked. The
                # NVRAM patch clears the lock and does work while it is on,
                # through the firmware's own window, so do that first.
                self.step("BIOS Lock is on, so clearing it before the restore")
                log.info("flashrom cannot write the BIOS region while the lock is on, "
                         "and the fix that clears it works through the firmware's own "
                         "write window")
                # The pin goes first, while the chip and the firmware's copy
                # of NVRAM still agree. After `phase_write` a variable write
                # makes the firmware put that copy back over what was written.
                self.pin_this_boot(ctl)
                img, patch = self.phase_patch(data, append=False)
                if patch and not self.phase_write(ctl, img, patch, facts):
                    self.fail("could not clear BIOS Lock, so the restore cannot write")
                self.step("rebooting so the hardware picks the lock up")
                if not self._restart(ctl):
                    self.fail("this unit would not restart, so BIOS Lock "
                              "cannot come off in hardware and the restore "
                              "cannot write. Pull its power and run this "
                              "again.")
                if not self._back_up():
                    self.fail("the unit did not come back after the reboot")
                self._wait_until_ready()
                facts = self.root(ctl)
                if facts.get("ble"):
                    self.fail("BIOS Lock is still on after clearing it and rebooting, so "
                              "the BIOS region cannot be written")
                self.check_nvram_survived(ctl)
                log.ok("BIOS Lock is off, so the restore can write")
                data = self.phase_backup(ctl)

            self.step("what differs from the reference")
            restore.report_diff(data, ref)
            log.info("only the BIOS region is written; the ME's own area drifts on every "
                     "boot and is left alone")
            if not self.ask("erase and rewrite the BIOS region of %s from %s?"
                            % (self.host, os.path.basename(ref_path))):
                self.fail("not writing")
            self.step("writing the reference back")
            self.nvram_written = True
            self.mark_unsafe(
                "the BIOS region of this unit is being erased and written back "
                "from %s. Until it verifies, part of it is erased."
                % os.path.basename(ref_path))
            ok, out = restore.write_reference(ctl, ref)
            if not ok or "Failed" in out:
                log.warn("flashrom reported a problem writing the BIOS region; the "
                         "read-back below is what decides")
            self.step("verifying by reading the chip back")
            back, _ = stage.read_flash(ctl, self.st.file("after-restore.bin"),
                                       label="after-restore")
            left = restore.block_diff(back, ref, *restore.BIOS_REGION)
            if left:
                log.fail("%d blocks in the BIOS region still differ from the reference"
                         % len(left))
                for o, n in left[:10]:
                    log.fail("  block %#09x, %d bytes" % (o, n))
                self.fail(
                    "the restore did not complete, so part of this unit's BIOS "
                    "region is erased. DO NOT RESTART IT - run the same command "
                    "again and it writes the rest. If flashrom refused the "
                    "write, check BIOS Lock: it has to be off for flashrom to "
                    "touch the BIOS region.")
            log.ok("the whole BIOS region matches the reference byte for byte")
            self.mark_safe()
            after = restore.stock_facts(back)
            restore.print_stock_facts(after)
            self.st.set(restored_sha=stage.sha(back), stock_facts=after)
            self.st.done("restore")
            # Before the reboot, for the same reason the mark goes on before
            # it: the channel this is written over takes minutes to come back,
            # and a unit that went on saying it was unlocked when it is not is
            # the worst thing a restore could leave.
            self.unmark(ctl)
            # the unit is stock in NVRAM but still running with the old
            # settings. An `unlock` leaves a one-shot pointing at removable
            # media and does not restart the unit, so this restart is the one
            # that would consume it.
            if self.opt.keep_agent:
                log.info("leaving the agent running, as asked; the unit is not "
                         "being tidied up or restarted")
            else:
                self.phase_finish(ctl, reboot=reboot, leave_splash=False)
        if reboot and not self.verify_restored(ref):
            return False
        log.banner("PROCESS DONE - THIS UNIT IS BACK TO STOCK",
                   "%s  %s" % (self.host, self.st.get("serial") or ""))
        return True

    def check_reference_is_this_unit(self, data, ref, ref_path):
        """Refuse a reference image that came off a different board.

        The descriptor and GbE hold this board's own identity and are never
        written by this tool. This is the one unattended path that erases and
        writes megabytes from a file somebody named by hand, so the check runs
        before the first write and before the reboot - not after them.
        """
        from . import restore
        summary = {}
        for name, lo, hi in restore.REGIONS:
            if name in ("descriptor", "GbE"):
                blocks = restore.block_diff(data, ref, lo, hi)
                summary[name] = (len(blocks), sum(c for _, c in blocks))
        foreign = [name for name in ("descriptor", "GbE")
                   if summary.get(name, (0,))[0]]
        if not foreign:
            return True
        for name in foreign:
            blocks, byts = summary[name]
            log.fail("the %s region of %s differs from this unit in %d blocks "
                     "(%d bytes)" % (name, os.path.basename(ref_path), blocks, byts))
        if self.opt.any_reference:
            log.warn("the %s differs, so this file is from another unit - "
                     "writing it anyway, as asked" % " and ".join(foreign))
            return True
        self.fail(
            "this reference did not come off this unit - the descriptor and "
            "GbE should be identical and %s not. Use this unit's own backup, "
            "which is kept beside the program. Nothing has been written and "
            "the unit has not been restarted."
            % ("it is" if len(foreign) == 1 else "they are"))

    def verify_restored(self, ref):
        """Read the chip again after the restart and say whether it is stock.

        `restore` used to verify the BIOS region byte for byte, restart the
        unit, and print BACK TO STOCK without ever looking again. On
        K0008009 a second audit pass caught it doing exactly that on a unit
        that came back unlocked: the firmware had put its own copy of NVRAM
        back over the restored one. The cause is gone - nothing writes a
        variable after the flash write now - and this is the check that says
        so rather than the banner assuming it.
        """
        from . import restore as _restore
        self.step("reading the chip back after the restart")
        try:
            with self.control() as ctl:
                self.root(ctl)
                # Staged again: `phase_finish` took our files off the unit
                # before the restart, flashrom among them, and only
                # `phase_backup` used to put it back.
                stage.stage_tools(ctl, self.opt.flashrom)
                data, _ = stage.read_flash(ctl, self.st.file("after-restore-boot.bin"),
                                           label="after-restore-boot")
                left = _restore.block_diff(data, ref, *_restore.BIOS_REGION)
                facts = _restore.stock_facts(data)
                cntl = (self.facts or {}).get("bios_cntl")
                ble = None if cntl is None else (cntl >> 1) & 1
                _restore.print_stock_facts(facts, bios_cntl=cntl)
                self.phase_finish(ctl, leave_splash=False)
        except Exception as e:
            log.warn("could not read the chip back after the restart (%s), so "
                     "nothing here can confirm the unit is still stock" % e)
            return True
        if left:
            # Expected, and not a verdict: the firmware writes its own
            # variables on every boot. One or two blocks is what that looks
            # like. What B14 looks like is 36 blocks and a unit that is no
            # longer stock.
            log.info("%d block%s of the BIOS region differ from the reference, "
                     "which is the firmware writing its own variables on the "
                     "boot it has just done" % (len(left),
                                                "" if len(left) == 1 else "s"))
        if facts.get("stock") and (ble is None or ble):
            log.ok("this unit is stock after the restart: every setting the fix "
                   "turns off is on again%s"
                   % ("" if ble is None else ", and BIOS Lock is latched in "
                      "hardware (BIOS_CNTL %#04x)" % cntl))
            return True
        log.fail("this unit is NOT stock after the restart, although the whole "
                 "BIOS region matched the reference before it.")
        if ble is not None and not ble:
            log.fail("BIOS Lock is off in hardware (BIOS_CNTL %#04x), which a "
                     "stock unit never is." % cntl)
        self.fail(
            "the firmware has put its own copy of NVRAM back over the restored "
            "one. Nothing is damaged - run the same command again. If it "
            "happens twice, send the debug log: something wrote a boot "
            "variable between the flash write and the restart, which is the "
            "one thing that does this.")


def ctl_progress(ctl):
    """What the hub has done for us so far, as one comparable tuple.

    Through a function rather than straight off the object so a fake control
    server in a test, and an agent from a build before this, both answer
    something rather than raising.
    """
    try:
        return ctl.progress()
    except AttributeError:
        return (getattr(ctl, "script_fetches", 0),
                getattr(ctl, "agent_fetches", 0),
                len(getattr(ctl, "stages", ())),
                getattr(ctl, "python_fetches", 0))


def _reached_how(ctl):
    """What the hub actually did reach us with, for a line that says why."""
    bits = []
    for n, what in ((ctl.script_fetches, "fetched the payload's script"),
                    (ctl.agent_fetches, "fetched the agent"),
                    (len(ctl.stages), "sent %d of the payload's own marks"
                                      % len(ctl.stages)),
                    (ctl.oob_fetches, "fetched the page we lent it"),
                    (len(ctl.page_marks), "rendered that page")):
        if n:
            bits.append(what)
    return " and ".join(bits) if bits else "somehow"


def choose_writer(facts, want="auto"):
    """Which writer can actually reach the BIOS region, given these facts.

    Returns (writer, warning or None). Getting it wrong is quiet: flashrom reads
    the region permissions once at startup and calls the BIOS region read-only
    when BIOS Lock is on, so it changes no bytes and **reports success**. The spi
    writer opens the firmware's own write window with SmiFlash's write-enable
    SMI, which sets InSMM.STS and does not clear it on the way out, so ordinary
    cycles from the OS reach the region.

    The afu writer is never chosen: its program and erase commands are gated on
    the BIOS Guard protocol, which this platform does not publish.
    """
    locked = bool(facts.get("ble") or facts.get("smm_bwp"))
    if want == "flashrom" and facts.get("smm_bwp"):
        return "spi", ("SMM_BWP is set and flashrom cannot open the InSMM.STS window, "
                       "so it would change no bytes while reporting success; using the "
                       "spi writer instead")
    if want != "auto":
        return want, None
    return ("spi" if locked else "flashrom"), None


def can_append(facts, want="auto"):
    """Can a write add a new NVRAM entry, rather than only clear bits?

    Only where it reaches the chip directly. Through the firmware's own write
    window the firmware writes a variable of its own and rebuilds the store
    around the new entry from its boot-time copy.
    """
    if facts.get("ble") or facts.get("smm_bwp"):
        return False
    return choose_writer(facts, want)[0] in ("flashrom", "spi")


def _switch_value(shown):
    """The switch string out of `devtools show-cmdline-switch` output."""
    lines = [ln.strip() for ln in shown.splitlines() if ln.strip()]
    body = [ln for ln in lines
            if not ln.lower().startswith("custom command line switches")]
    return " ".join(body).strip()


def wait_until_down(host, timeout=120, quiet=False):
    """Wait for the hub to stop answering tcp/22. True once it has.

    For the one restart this tool does not expect the unit back from: the run
    that armed a one-shot removable boot. Seeing it go is all the confirmation
    there is, because what comes up next is the operator's installer and owes
    us nothing.
    """
    start = time.time()
    while time.time() - start < timeout:
        if not identify.tcp_open(host, 22, timeout=2):
            if not quiet:
                log.info("it went down after %.0fs" % (time.time() - start))
            return True
        time.sleep(3)
    if not quiet:
        log.warn("it was still answering tcp/22 %ds after being asked to restart"
                 % timeout)
    return False


def wait_for_reboot(host, timeout=420):
    """Wait for the hub to go away and come back on tcp/22."""
    start = time.time()
    went = False
    while time.time() - start < timeout:
        up = identify.tcp_open(host, 22, timeout=2)
        if not up:
            went = True
        elif went:
            log.info("back after %.0fs" % (time.time() - start))
            return True
        time.sleep(3)
    log.warn("it did not come back within %ds" % timeout)
    return False
