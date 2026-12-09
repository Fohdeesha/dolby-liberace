#!/usr/bin/env python3
"""Checks for the parts of the tool that need no hub.

Each case here is something that was actually got wrong against the live unit
first: the CLI's quoting, the wrapped command echo, the User-Agent form, the
fix refusing on an already-fixed unit.

usage: python -I tests/test_protocol.py [path-to-a-16MB-dump ...]
"""
import os
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import importlib.util  # noqa: E402

from liberace.engine import blobs, control, identify as ident  # noqa: E402
from liberace.engine import cli as epsh  # noqa: E402
from liberace.engine import dapi, job, log as _log  # noqa: E402
from liberace.engine import peek, provision, pukey  # noqa: E402
from liberace.engine import stage as flash  # noqa: E402


def _hub_module(name):
    """Import a hub-side script here, to check the wire formats it builds.

    These run on the hub's Python 3.5 and ship as data rather than as part
    of the package, so they are loaded by path.
    """
    path = blobs.path("hub", name)
    spec = importlib.util.spec_from_file_location(name[:-3], path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


hub_smm = _hub_module("smm.py")

FAILED = []


def check(name, got, want):
    if got == want:
        print("  ok    %s" % name)
    else:
        print("  FAIL  %s\n          got  %r\n          want %r" % (name, got, want))
        FAILED.append(name)


def marks_that_end_a_wait():
    '''A mark that means the script stopped has to end the wait.

    Measured on K0005169: the hub said it had no interpreter 169 s into the
    run, and the run went on waiting for an agent for another 534 s - and
    restarted the unit in the middle of it. Nothing arrives after one of
    these marks, so the wait is dead time and the restart is worse.'''
    print("marks that mean the payload has stopped")

    def bare():
        c = control.Control.__new__(control.Control)
        c._lock = threading.Lock()
        c.stages = []
        c.page_marks = []
        c.gave_up = None
        c.last_progress = None
        c.hinted = False
        c.hello_at = None
        c.facts = None
        c.agent_fetches = c.oob_fetches = c.script_fetches = 0
        c.python_fetches = 0
        return c

    c = bare()
    c.mark("10.0.0.1", "/m/here")
    check("a mark that means progress is not giving up", c.gave_up, None)
    c.mark("10.0.0.1", "/m/nounpack")
    check("one that means it stopped is", c.gave_up, "nounpack")
    t0 = time.time()
    check("and the wait ends there", c.wait_hello(timeout=20), None)
    check("without sitting out the timeout", time.time() - t0 < 5, True)

    # The other half: ten megabytes of interpreter, thirty unpacked into a
    # tmpfs and then started, which takes longer than any fixed patience. A
    # mark that says the slow part is happening has to extend the wait rather
    # than let it run out underneath it.
    c2 = bare()
    c2.PROGRESS_GRACE = 4
    c2.mark("10.0.0.1", "/m/gotpython")
    check("a progress mark is remembered", bool(c2.last_progress), True)
    t0 = time.time()
    c2.wait_hello(timeout=1)
    check("and the wait follows it, not the clock", time.time() - t0 >= 3, True)


def a_timed_out_job_is_dropped():
    '''A job nobody is waiting for must not be handed to a late agent.

    `call` used to leave the job in the queue when it timed out, so an agent
    that turned up afterwards was given a command minutes after the run had
    given up on it, with nothing reading the result.'''
    print("a job that timed out")
    c = control.Control.__new__(control.Control)
    c._lock = threading.Lock()
    c._queue = []
    c._results = {}
    c._next_id = 1
    c.runid = "abc"
    try:
        c.call("sh", timeout=0.4, cmd="true")
    except TimeoutError:
        pass
    check("is not left for the next agent to pick up", c._queue, [])
    check("so a late agent is given nothing", c.take_job("10.0.0.1", "abc"), "")


def helpers_use_the_interpreter_that_is_there():
    '''A firmware with no Python runs the agent under the one this tool carries.

    Everything else that runs on the hub was started as `python3`, which on
    that firmware is not a command at all - so such a unit would get root,
    read its flash, and fail on the write, which is the whole point of the
    run. The agent says what works and the tool uses that.'''
    print("the interpreter the hub's helpers run under")
    c = control.Control.__new__(control.Control)
    c.python = "python3"
    check("python3 until the hub says otherwise", c.python, "python3")
    c.note_python({"uid": 0})
    check("a hub that says nothing changes nothing", c.python, "python3")
    c.note_python({"python": "/lib/ld-linux-x86-64.so.2 /tmp/.dvhpy/python/bin/python3.11"})
    check("and what it says is what helpers are started with",
          c.python.endswith("python3.11"), True)

    agent = _hub_module("agent.py")
    cmd = agent.python_cmd()
    check("the agent works out a command that runs", bool(cmd), True)
    # `facts()` itself calls os.getuid, which this suite also runs on
    # Windows, so the fact that it reports it is read out of the source.
    src = open(blobs.path("hub", "agent.py"), encoding="utf-8").read()
    check("and the agent reports it in its facts",
          'f["python"] = python_cmd()' in src, True)
    # Worked out once: `facts()` is asked by the check-in, by every liveness
    # probe and before every BIOS_CNTL read, and each one was running up to
    # five interpreters to answer the same question.
    import time as _t
    t0 = _t.time()
    again = agent.python_cmd()
    check("and the same answer comes back", again, cmd)
    check("without running an interpreter again", (_t.time() - t0) < 0.02, True)

    # Structural, because this was eight call sites and one of them was the
    # writer: nothing may hard-code the interpreter's name again.
    import re as _re
    bad = []
    here = os.path.dirname(os.path.abspath(__file__))
    eng = os.path.join(os.path.dirname(here), "liberace", "engine")
    for name in sorted(os.listdir(eng)):
        if not name.endswith(".py"):
            continue
        text = open(os.path.join(eng, name), encoding="utf-8").read()
        for m in _re.finditer(r'sh\(\s*"python3[ "]', text):
            bad.append("%s:%s" % (name, text[:m.start()].count(chr(10)) + 1))
    check("no helper is started as python3 any more", bad, [])


def _job_source():
    return open(os.path.join(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))), "liberace", "engine", "job.py"),
        encoding="utf-8").read()


def marks_can_be_taken_back():
    '''A mark that says the script gave up belongs to the payload that said it.

    It was set once and never cleared, so a reboot, a re-arm or a second
    shape all started with the answer already decided - and the browser
    starts its GPU process and its renderers together, every one of them
    runs the script, so one of them failing to download the agent said "gave
    up" while another was getting on with it.'''
    print("\na mark that says the script gave up")
    c = control.Control.__new__(control.Control)
    c.stages, c.page_marks = [], []
    c.gave_up = c.gave_up_at = c.last_progress = None
    c._lock = threading.Lock()
    c.mark("1.2.3.4", "/m/noagent")
    check("a terminal mark stops a wait", c.gave_up, "noagent")
    check("and says when it arrived", c.gave_up_at is not None, True)
    c.mark("1.2.3.4", "/m/fetched")
    check("a mark that means progress takes it back", c.gave_up, None)
    check("and clears the time with it", c.gave_up_at, None)

    c.hello_at = None
    c.hinted = False
    c.agent_fetches = c.oob_fetches = c.script_fetches = c.python_fetches = 0
    c.mark("1.2.3.4", "/m/nounpack")
    # no progress mark standing, or the wait below follows that one for
    # three minutes - which is its job, and is the recovery gate's to check
    c.last_progress = None
    when = c.gave_up_at
    check("a wait that began after the mark does not end on it",
          c.wait_hello(timeout=0.3, since=when + 5), None)
    check("the mark is still there", c.gave_up, "nounpack")
    c.forget_marks()
    check("and arming again forgets it", c.gave_up, None)


def a_restart_replaces_the_old_browser():
    '''The restart exists for the browser running an earlier command line.

    It used to refuse whenever anything answered the debugging port, which is
    exactly the state a half-finished run leaves - so the one call that makes
    the launcher read the file this run wrote was never made.'''
    print("\nthe browser restart replaces the one that was already there")

    j = job.Job.__new__(job.Job)
    j.host = "192.0.2.9"
    j._browser_was = "old-one"
    asked = []
    was = (control.browser_id, job.dapi.reachable, job.dapi.Dapi)

    class FakeDapiCall:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *e):
            return False

        def call(self, obj, method, args=None):
            asked.append((obj, method))
    try:
        job.dapi.reachable = lambda *a, **k: True
        job.dapi.Dapi = FakeDapiCall
        control.browser_id = lambda *a, **k: "old-one"
        check("the old browser is replaced", j._restart_browser("old-one"), True)
        check("by one call over the control channel", asked,
              [("appManager", "restartWale")])
        del asked[:]
        control.browser_id = lambda *a, **k: "a-new-one"
        check("a browser that was not there before is left alone",
              j._restart_browser("old-one"), False)
        check("and nothing was asked for", asked, [])
        check("after a reboot, any browser at all is left alone",
              j._restart_browser(), False)
        control.browser_id = lambda *a, **k: None
        check("and with nothing answering, one is asked for",
              j._restart_browser(), True)
    finally:
        (control.browser_id, job.dapi.reachable, job.dapi.Dapi) = was


def the_path_a_unit_names_is_not_overruled():
    '''The walk over both known paths is for a firmware nobody has seen.

    Which file each generation's wal-e reads was taken out of the binaries, so
    a unit that names its own web engine has answered the question - and
    arming the other one over that is replacing an answer with a guess, as
    well as spending the run's remaining attempts on it.'''
    print("\na path the unit's own web engine names is not overruled")
    check("67 names its own", control.flag_path_for_wae("67-3396.14"),
          control.CEF_INIT)
    check("72 names its own", control.flag_path_for_wae("72-3626.33"),
          control.FLAG_PATH)
    check("and phase_root asks before arming the other one",
          "known = control.flag_path_for_wae(self.st.get(" in _job_source(), True)


def a_restore_takes_the_splash_away():
    '''A unit back to stock must not be left showing this tool's picture.

    `phase_finish` installed the splash on every path, including the one a
    restore ends on - so a unit returned to stock pointed its app at a page
    this tool had put on it, which is the same mistake as a unit that says
    "unlocked" and is not.'''
    print("\na restore takes the splash away")
    from liberace.engine import splash
    check("the splash knows its own URLs", splash.ours(splash.URL), True)
    check("and a unit's own is not one of them",
          splash.ours(splash.STOCK_URL), False)
    check("nor is nothing at all", splash.ours(""), False)
    check("there is a way to take it away", hasattr(splash, "take_away"), True)
    src = _job_source()
    check("and a restore asks for it", "leave_splash=False" in src, True)
    check("while an unlock still leaves one",
          "splash.leave(ctl, self.host" in src, True)


def the_mark_goes_on_before_the_reboot():
    '''The mark was written into a control channel that was not up yet.

    tcp/22 answers about 35 s after a restart and core_services minutes
    later, and the mark went on after the run's final reboot - so every unit
    that arrived with BIOS Lock on, which is every unit this tool is for, was
    left unmarked.'''
    print("\nthe mark goes on before the final reboot")
    import inspect as _i
    src = _job_source()
    check("it is written before the reboot",
          src.index("self.mark_unlocked(ctl)")
          < src.index("self.phase_finish(ctl, reboot=reboot"), True)
    check("and only once", src.count("self.mark_unlocked(ctl)"), 1)
    # and not at all on a unit where part of the fix could not be reached
    check("and not on a unit the fix could not finish",
          'if done and not self.st.get("fix_missing"):' in src, True)
    check("and it waits for the channel when it has to",
          "wait=self.MARK_WAIT" in src, True)

    waited = []
    was = (dapi.reachable, dapi.wait_reachable, dapi.answers, dapi.wait_usable)
    try:
        dapi.reachable = lambda *a, **k: False
        dapi.answers = lambda *a, **k: False
        dapi.wait_reachable = (lambda h, timeout=0, **k:
                               waited.append(timeout) or False)
        dapi.wait_usable = (lambda h, timeout=0, **k:
                            waited.append(timeout) or False)
        check("a refused channel is waited for rather than written into",
              dapi.write_mark("192.0.2.9", "x", wait=99), None)
        check("for as long as it was given", waited, [99])
        # A socket that accepts is not a channel that serves: the wait has to
        # be on one that answers a question, not on one that connects.
        check("and the wait is for a channel that really answers",
              "wait_usable" in _i.getsource(dapi.write_mark), True)
    finally:
        (dapi.reachable, dapi.wait_reachable, dapi.answers,
         dapi.wait_usable) = was


def another_build_is_not_already_fixed():
    '''An empty patch means "already done" only where the fix could read it all.

    The three records the fix edits are found by name and edited by length:
    `Setup` at 0x104f with BIOS Lock at 0x8e2, `AMITSESetup` at 0x8d,
    `SecureBootSetup` at 7. Those are this firmware build's, and a record that
    matched by name and not by length was skipped in silence - so on another
    build the patch came back empty, the write reported "already has every
    byte the fix wants", the banner said BIOS UNLOCKED and the unit recorded
    that this tool unlocked it, with BIOS Lock still on. K0005169's BIOS is a
    2.1.3.32 build nobody has looked inside.'''
    print("\na firmware laid out differently is not already fixed")
    from liberace.engine import biosfix, restore
    check("the lengths the fix knows are written down once",
          sorted(biosfix.RECORD_LENGTHS), ["AMITSESetup", "SecureBootSetup",
                                           "Setup"])
    base = {"bios_lock_on": 0, "attempt_secure_boot_on": 0,
            "factory_key_provision_on": 0, "password_set": 0,
            "stock_admin_hash": 0, "pk_entries": 2, "pk_valid": 0,
            "stores": 2}
    was = (restore.read_settings, biosfix.compute_nvram_patch)
    try:
        biosfix.compute_nvram_patch = lambda img, *a, **k: (img, [], {}, [])
        restore.read_settings = lambda img: dict(
            base, setup_records=2, securebootsetup_records=2,
            amitse_records=2, other_length={})
        f = restore.stock_facts(b"")
        check("an empty patch on a unit the fix could read is fixed",
              f["fixed"], True)
        # the dangerous one: the fix found no record of a kind it edits, so
        # the patch is empty because it could not look, not because there is
        # nothing left to do
        restore.read_settings = lambda img: dict(
            base, setup_records=0, securebootsetup_records=2,
            amitse_records=2, other_length={"Setup": set([0x1052])})
        f = restore.stock_facts(b"")
        check("and on one whose Setup it never found, it is not",
              f["fixed"], False)
        check("which is said with the length that was there instead",
              f["other_length"], {"Setup": [0x1052]})
        # and the entries this unit really has beside the ones the fix edits -
        # a six-byte `Setup` on K0008009 - are not a verdict on their own
        restore.read_settings = lambda img: dict(
            base, setup_records=2, securebootsetup_records=2,
            amitse_records=2, other_length={"Setup": set([6])})
        check("an odd entry beside the real ones is not one",
              restore.stock_facts(b"")["fixed"], True)
    finally:
        (restore.read_settings, biosfix.compute_nvram_patch) = was

    src = _job_source()
    check("a record of another length is counted, not edited",
          "counts[\"other_length\"] += 1"
          in open(os.path.join(os.path.dirname(os.path.dirname(
              os.path.abspath(__file__))), "liberace", "engine",
              "biosfix.py"), encoding="utf-8").read(), True)
    check("the run records what it could not reach",
          "self.st.set(fix_missing=missing)" in src, True)
    check("and does not mark a unit it could not finish",
          "if done and not self.st.get(\"fix_missing\"):" in src, True)
    check("nor claim it in the banner",
          "PART DONE - THIS FIRMWARE NEEDS A LOOK" in src, True)
    check("and a reboot is not spent on a lock that was never cleared",
          "a reboot would not change that" in src, True)


def the_log_settings_cannot_be_put_back_on_after_the_run():
    """`close()` restores them; a re-arm still running would set them again.

    `rearm()` hands off to a thread that keeps asking until the unit's control
    channel answers. That thread can be inside a 25 second session when the run
    ends, and `_arm()` only looked at `_stop` between iterations - so an arming
    that finished afterwards would record the values this tool had set as "what
    the unit had", turn every module up to DETRC again and point the unit's log
    at a listener that is closed, with nothing left to undo any of it.
    """
    print("")
    print("a re-arm cannot outlive the restore")
    from liberace.engine import syslog as _sl
    import inspect as _i

    cap = _sl.Capture("192.0.2.9", loud=False)
    cap.target = "192.0.2.1:5514"
    cap._stop = True
    touched = []
    cap._put = lambda n, v: touched.append(n) or True
    check("an arming that starts after the stop does nothing",
          cap._arm(), False)
    check("and writes no setting", touched, [])
    check("and claims nothing", cap._armed, False)

    src = _i.getsource(_sl.Capture._arm)
    check("it is checked more than once in there",
          src.count("if self._stop:"), 3)
    closing = _i.getsource(_sl.Capture.close)
    check("and the close waits for that thread", "t.join(" in closing, True)
    check("before putting anything back",
          closing.index("t.join(") < closing.index("self._set_back("), True)

    # And the ending has to describe what happened, not what the flag says.
    out = _i.getsource(_sl.Capture.__exit__)
    check("a log that did arrive is never called missing",
          "if not armed and not got:" in out, True)

    # A leftover of ours is never recorded as the unit's own setting. Found by
    # a second audit pass on K0008009, which arrived to find the unit still
    # streaming to 192.168.1.10:5514 from an earlier run - and the run that
    # found it recorded that as the unit's own and put it faithfully back.
    print("")
    print("a log address this tool left behind is not the unit's own")
    here = "192.168.1.10"
    for name, value, want in (
            ("our own machine and port", "192.168.1.10:5514", True),
            ("our port from another machine", "10.15.0.102:5514", True),
            ("the next port up, which _bind walks to", "10.0.0.5:5515", True),
            ("a real syslog server", "10.0.0.5:514", False),
            ("a hostname on 514", "logs.example.com:514", False),
            ("nothing at all", "", False),
            ("None", None, False),
            ("not an address", "somewhere", False)):
        check(name, _sl.ours(value, here), want)

    cap = _sl.Capture("192.0.2.9", loud=False)
    cap.target = "192.168.1.10:5514"
    cap._stop = False
    cap._armed = False

    class _Chan:
        def __init__(self, held):
            self.held = held
            self.wrote = []

        def real_name(self, n):
            return n

        def value(self, n):
            return self.held.get(n)

        def set_value(self, n, v, must=True):
            self.wrote.append((n, v))
            return 0

        def set_and_confirm(self, n, v, tries=2):
            # the real one writes and reads back; this one accepts anything
            # the fake hub would hold, which is every level
            self.wrote.append((n, v))
            self.held[n] = v
            return True

        def close(self):
            pass

    held = {_sl.ADDRESS: "192.168.1.10:5514", _sl.ENABLE: True}
    for n in _sl.NOISY:
        held[n] = "INFO"
    was_sess, was_reach = _sl.dapi.Session, _sl.dapi.reachable
    try:
        _sl.dapi.Session = lambda *a, **k: _Chan(held)
        _sl.dapi.reachable = lambda *a, **k: True
        cap._arm()
    finally:
        (_sl.dapi.Session, _sl.dapi.reachable) = (was_sess, was_reach)
    check("the leftover address is recorded as off, not as itself",
          cap.was.get(_sl.ADDRESS), "")
    check("and so is the enable beside it", cap.was.get(_sl.ENABLE), False)
    check("while the levels are still recorded as found",
          cap.was.get(_sl.NOISY[0]), "INFO")

    # And the ending must not claim a reboot undoes what it does not.
    closing = _i.getsource(_sl.Capture.close)
    check("close no longer says a reboot resets the address",
          "a reboot resets them anyway" in closing, False)
    check("it says what is really left behind",
          "the address it does not" in closing, True)
    # Enable before Address: a lost write then leaves the unit quiet rather
    # than streaming somewhere it should not.
    check("the enable is turned off before the address changes",
          "for name in (ENABLE, ADDRESS):" in closing, True)
    check("and every setting put back is confirmed",
          "set_and_confirm" in _i.getsource(_sl.Capture._set_back), True)
    # The levels were never actually raised: setParameter answers 0 to a value
    # it throws away, so the walk stopped at DETRC on a hub that has no DETRC.
    arming = _i.getsource(_sl.Capture._arm)
    check("the levels are confirmed, not assumed",
          "self.chan.set_and_confirm(name, level)" in arming, True)
    check("and the ladder carries the names this firmware really has",
          "VERBOSE1" in _sl.LEVELS, True)
    check("and a unit that takes none of them is said so",
          "would not take any of the louder log " in arming, True)



def the_server_only_believes_this_run():
    """Ids restart at 1 in every run and `/result` needed no run id.

    So the agent of an interrupted run, finishing its long job, answered the
    new run's job of the same number - and job 3 of a real run is
    `cat <switch file>`, the read that decides whether a unit is clean.
    """
    print("")
    print("the control server only believes this run")
    import inspect as _i

    ctl = control.Control("192.0.2.9", port=18455, servedir=".", uploaddir=".",
                          runid="mine")
    try:
        ctl.on_result("3", b'{"ok": true, "out": "from the old run"}', "theirs")
        check("a result from another run is dropped", ctl._results, {})
        ctl.on_result("3", b'{"ok": true, "out": "ours"}', "mine")
        check("and one from this run is kept", 3 in ctl._results, True)
    finally:
        ctl.httpd.server_close()

    src = _i.getsource(control._Handler.do_POST)
    check("uploads need the run id too", "refusing an upload" in src, True)
    shsrc = _i.getsource(control.Control.sh)
    check("a job that ran out of time is not an empty answer",
          'res.get("timeout")' in shsrc, True)

    # ssh failures go through the ladder that exists for them
    spawn = _i.getsource(epsh.Session._spawn)
    check("a refused tcp/22 is a CliError", "raise CliError(" in spawn, True)
    login = _i.getsource(epsh.login)
    check("local mode is not retried once per password",
          "except LocalMode:" in login, True)

    # the listener
    from liberace.engine import syslog as _sl
    lsrc = _i.getsource(_sl.Listener.__init__)
    check("the udp listener does not share its port",
          "setsockopt" in lsrc, False)
    run = _i.getsource(_sl.Listener.run)
    check("and only the unit this run is about is heard",
          "self.only and peer[0] != self.only" in run, True)

    # the flags
    from liberace.engine import job as _j
    fin = _i.getsource(_j.Job.phase_finish)
    check("--keep-payload leaves the payload in place",
          "if self.opt.keep_payload:" in fin, True)
    rs = _i.getsource(_j.Job._restore_stock)
    check("and restore --keep-agent is honoured",
          "if self.opt.keep_agent:" in rs, True)

    # the splash keeps what it found until it knows the writes landed
    from liberace.engine import splash as _s
    ta = _i.getsource(_s.take_away)
    check("the splash originals are not forgotten on a failed restore",
          "if not left:" in ta, True)
    pt = _i.getsource(_s.point)
    check("and this run's own SetupCompleted is not recorded as the unit's",
          "was[name] = False" in pt, True)



def main(dumps):
    helpers_use_the_interpreter_that_is_there()
    marks_can_be_taken_back()
    a_restart_replaces_the_old_browser()
    the_path_a_unit_names_is_not_overruled()
    a_restore_takes_the_splash_away()
    the_mark_goes_on_before_the_reboot()
    another_build_is_not_already_fixed()
    marks_that_end_a_wait()
    a_timed_out_job_is_dropped()
    the_log_settings_cannot_be_put_back_on_after_the_run()
    the_server_only_believes_this_run()

    print("power user key")
    key, crc, X = pukey.build(2213)
    # the key the live unit accepted: "Key is valid", expires 2038
    check("serial 2213", pukey.fmt(key).upper(), "AE5D:3B1C:256D:F5E2")
    check("scramble round-trips", pukey.scramble(key), X)
    for devid in (1, 2213, 9999, 123456):
        k, _, x = pukey.build(devid)
        if pukey.scramble(k) != x:
            FAILED.append("scramble %d" % devid)
    print("  ok    scramble round-trips for 1, 2213, 9999, 123456")

    print("serial parsing")
    check("K0002213", ident.serial_id("K0002213"), 2213)
    check("VPU9000-K0000001 tail", ident.serial_id("K0000001"), 1)
    check("no letters", ident.serial_id("2213"), 2213)
    check("nonsense", ident.serial_id("not-a-serial"), None)
    check("empty", ident.serial_id(""), None)
    # Against a CN, which is what `identify` matches it against - and
    # anchored, because unanchored and case-insensitive it matched
    # ordinary host names and listed them as hubs with serials, ticked.
    check("certificate CN", ident.CN_RE.search("VPU9000-K0002213").groups(),
        ("VPU9000", "K0002213"))
    for nothub in ("esx01-a1", "web01-b2.example.com", "NAS542-B1234",
                   "WIN10-A1B2C3", "vpu9000-k0002213",
                   "host-VPU9000-K0002213"):
        check("  not a hub: %s" % nothub,
              bool(ident.CN_RE.search(nothub)), False)
    check("Dolby OUI", ident.is_dolby_mac("00:d0:46:0e:0e:7e"), True)
    check("other OUI", ident.is_dolby_mac("00:11:22:33:44:55"), False)

    print("CLI quoting (the hub refuses a bare inner quote, keeps a backslashed one)")
    check("plain", epsh.quote_arg("a b"), '"a b"')
    check("inner quote", epsh.quote_arg('exec /usr/bin/gui "$@"'),
          '"exec /usr/bin/gui \\"$@\\""')

    print("payload")
    pay = control.payload("10.0.0.1", 8399)
    for piece in ("--remote-debugging-port=9222", "--renderer-cmd-prefix=/bin/sh",
                  "--gpu-launcher=/bin/sh",
                  "--browser-subprocess-path=" + control.FLAG_PATH,
                  "http://10.0.0.1:8399/s",
                  'exec %s "$@"' % control.BROWSER_BINARY):
        if piece not in pay:
            FAILED.append("payload missing %s" % piece)
    print("  ok    payload has every switch, the url and the exec")
    # CEF runs the renderer as `<prefix> <browser-subprocess-path> --type=...`,
    # so the last thing the switch does has to turn the process back into that
    # renderer. /usr/bin/gui is the Qt launcher, not the browser: exec'ing it
    # starts a whole second browser, and its renderers start a third.
    check("the exec hands back to the browser, not the launcher",
          'exec /usr/bin/gui "$@"' in pay, False)
    check("and the browser is the binary CEF actually runs",
          control.BROWSER_BINARY, "/usr/bin/wal-e")
    check("the script checks the browser is there before relying on it",
          control.BROWSER_BINARY in control.run_script("10.0.0.1", 8399), True)
    check("and says so if it is not",
          "/m/nobrowser" in control.run_script("10.0.0.1", 8399), True)
    check("payload has no newline", "\n" in pay, False)
    # Asking for no debugging port used to be a feature. wal-e reads the
    # switch file only if "remote-debugging-port" is somewhere in it -
    # measured in the binary - so a payload without it is one the hub never
    # looks at, and building one is refused rather than sent.
    try:
        control.payload("10.0.0.1", 8399, cdp_port=0)
        check("a payload with no debugging port is refused", "it was built", True)
    except ValueError as e:
        check("a payload with no debugging port is refused",
              control.CDP_SWITCH in str(e), True)

    # There is no length the hub silently enforces. It looked like there was
    # one because `show-cmdline-switch` truncates its own output at about 255
    # characters; the file holds every byte. Measured 2026-12-07 on a unit:
    # rulers of 240 to 320 characters all stored identically, and a
    # 599-character switch string still took effect on the browser. The cost of
    # believing otherwise was a payload wedged into 245 characters with no room
    # for a second way to download - which is what one unit needed.
    print("\nwhat the flag file is recognised by")
    # The flag file is checked twice in a run - to confirm the payload was
    # stored, and that it was removed - and both checks used to look for a
    # path the payload stopped containing in 0.1.15. One then failed on every
    # stock unit; the other would have called an armed unit clean.
    check("a payload is recognised as one", control.looks_like_payload(pay), True)
    check("an empty flag file is not", control.looks_like_payload(""), False)
    check("nor is what the tool leaves behind instead",
          control.looks_like_payload(control.plain_switches()), False)
    # Half of one still has to count: a flag file cut in the middle would run
    # a broken script and leave the browser spawning shells, so the tidy-up
    # must never call that unit clean.
    check("half of one still counts as ours",
          control.looks_like_payload(pay[:len(pay) // 2]), True)
    check("and a quarter of one, which is still a unit with a hook armed",
          control.looks_like_payload(pay[:len(pay) // 4]), True)
    check("the check does not depend on the agent's path",
          control.AGENT_PATH in pay, False)

    # Every shape has to be recognised as a payload. When the zygote shape was
    # added, the check still keyed on the renderer switch alone and called it
    # "not a payload" - which would have let the tidy-up report a unit clean
    # with root still armed on it.
    for shape in control.EVERY_SHAPE:
        p = control.payload("10.0.0.1", 8399, shape=shape)
        check("the %s shape is recognised as a payload" % shape,
              control.looks_like_payload(p), True)
        check("the %s shape fits what the hub keeps" % shape,
              len(p) <= control.SWITCH_LIMIT, True)
        if shape != "renderer":
            check("the %s shape never names the subprocess path" % shape,
                  "--browser-subprocess-path" in p, False)
            # `wrapshift` is the one that does NOT trust the path it was
            # handed: a firmware whose service manager hands the child
            # `/usr/bin/content_renderer.service` would have it exec a path
            # that is not there.
            if control.SHAPES[shape].get("shift"):
                check("the %s shape drops the path it was handed" % shape,
                      'shift;exec %s "$@"' % control.BROWSER_BINARY in p, True)
            else:
                check("the %s shape passes the child's own arguments on" % shape,
                      'exec "$@"' in p, True)
    check("the renderer shape is still what a run tries first",
          control.SHAPE_ORDER[0], "renderer")
    # A quoted shape kills every child on a firmware that does not strip the
    # quotes, and the walk leaves the last shape it tried armed - which left
    # one unit unable to render anything at all. So nothing a run walks by
    # itself may be quoted.
    for name in control.SHAPE_ORDER:
        if "'" in " ".join(control.SHAPES[name]["need"]):
            FAILED.append("the walk would try the quoted %s shape" % name)
    check("and every shape is still reachable by name",
          sorted(control.EVERY_SHAPE), sorted(control.SHAPES))

    # Reading the switch file's path out of the launcher's own init script is
    # what tells a unit whose browser will not run the payload from one whose
    # switch file is simply somewhere else. The first pattern for it was
    # greedy and missed the one real example it exists to match.
    from liberace.engine import peek
    real = 'if [ -r "/usr/dolby/data/poweruser/flag_devtools" ]; then'
    check("the path is read out of the real init script line",
          peek.switch_file_from_script(real), control.FLAG_PATH)
    check("and when the script reads it with cat",
          peek.switch_file_from_script("SW=$(cat %s)" % control.FLAG_PATH),
          control.FLAG_PATH)
    check("a firmware that moved it is read too",
          peek.switch_file_from_script('[ -r "/usr/dolby/sdata/devtools_flags" ]'),
          "/usr/dolby/sdata/devtools_flags")
    check("paths that are not the switch file do not win",
          peek.switch_file_from_script(
              chr(10).join([". /etc/profile",
                            "source /etc/profile.d/pulseaudio.sh", real])),
          control.FLAG_PATH)
    check("a script that names none gives none",
          peek.switch_file_from_script("case $1 in start) echo hi;; esac"), None)

    print("\nthe payload has to carry its own fallback")
    # The unit that would not take the payload runs our shell - its renderers
    # render our page through it, which nothing else could make them do - and
    # not one byte ever reached the control server. The only command before the
    # first marker was `busybox wget`, so one missing program made the whole
    # chain silent. With a single downloader in it, this check fails.
    # Each name has to be one only that fetcher uses: "wget -qO" is inside
    # "busybox wget -qO", so counting that would have called a payload with one
    # downloader in it a payload with two.
    ways = [w for w in ("busybox wget", "http_proxy= wget", "/dev/tcp",
                        "curl -sko", "python3 -c") if w in pay]
    print("  the payload can download with: %s" % ", ".join(ways))
    check("the payload names more than one way to download", len(ways) > 1, True)
    check("and says the shell ran before it tries any of them",
          pay.index("echo %s>%s" % (control.SHELL_RAN, control.ERR_PATH))
          < pay.index("busybox"), True)
    check("every attempt's complaint lands in the one file",
          pay.count(control.ERR_PATH), 1 + len(control.CHAIN))
    # A group redirecting all of them would be shorter and is exactly what a
    # truncating firmware cannot survive: a `{` cut in half makes the shell
    # fail to parse the whole line, trap and all. Measured on a unit.
    for ch in "(){}":
        if ch in pay[pay.index("trap ") + 40:]:
            FAILED.append("the payload has a %s after the trap" % ch)
    # A firmware that stores less of the switch file than was sent loses the
    # exec at the end, and its children then die in a loop. The trap is set
    # before anything else, so the cut costs the download and not the unit.
    check("the process is handed back even if the rest is cut off",
          pay.index("trap ") < pay.index("busybox"), True)
    for shape in control.EVERY_SHAPE:
        p = control.payload("10.0.0.1", 8399, shape=shape)
        if control.SHAPES[shape].get("shift"):
            hand = 'shift;exec %s "$@"' % control.BROWSER_BINARY
        elif control.SHAPES[shape]["argv0"]:
            hand = 'exec "$@"'
        else:
            hand = 'exec %s "$@"' % control.BROWSER_BINARY
        check("the %s shape hands back the same way twice" % shape,
              p.count(hand), 2)

    print("  payload is %d characters, sanity bound %d"
          % (len(pay), control.SWITCH_LIMIT))
    check("the payload is inside it", len(pay) <= control.SWITCH_LIMIT, True)
    worst = control.payload("255.255.255.255", 65535)
    print("  worst case %d characters" % len(worst))
    check("and still is for the longest address and port",
          len(worst) <= control.SWITCH_LIMIT, True)
    check("the exec survives in the worst case",
          worst.rstrip(";").endswith('"$@"'), True)
    try:
        control.payload("10.0.0.1", 8399, flag_path="/x" * 400)
        check("something absurd is refused, not sent", "it was allowed", True)
    except ValueError as e:
        check("something absurd is refused, not sent", "this allows" in str(e), True)

    print("\nthe payload says what it is, and can be read back")
    pay = control.payload("10.0.0.1", 8399)
    check("the payload carries the switch that opens the browser's argv",
          control.AUTOMATION in pay, True)
    check("and so does what is left behind instead of it",
          control.AUTOMATION in control.plain_switches(), True)
    check("which is still not mistaken for a payload",
          control.looks_like_payload(control.plain_switches()), False)
    # Every child of the browser runs with PATH=/usr/local/bin:/usr/bin:/bin
    # and busybox is /bin/busybox with no /usr/bin/busybox (measured on
    # K0008009). A firmware that differs in either made `busybox wget` a
    # command not found, which looks exactly like a shell that never ran.
    check("the chain tries busybox by absolute path as well as by name",
          "/bin/busybox wget" in pay and pay.count("busybox wget"), 2)
    check("and wget the same way",
          "/usr/bin/wget -T3 -qO" in pay and "= wget -T3 -qO" in pay, True)
    # The socket download needs nothing on the unit, but a connect that is
    # dropped rather than refused blocks the renderer for as long as the
    # kernel keeps trying - and a blocked port is the case it would be
    # reached for.
    for way in control.EXITS_ON_FAIL:
        check("%s is kept out of the chain" % way, way in control.CHAIN, False)
    # A download in the switch file runs inside a renderer the browser is
    # waiting for, and the launcher gives up on an app that has not loaded in
    # about fifteen seconds. busybox wget's own timeout is 900.
    check("every download in the chain is given a short timeout",
          all("-T3" in control.FETCHERS[w] for w in control.CHAIN), True)
    # An empty argument is not an empty file: epsh writes the word <string>
    # into it, so the switch file was never actually cleared.
    check("clearing the switch file writes something, not nothing",
          bool(control.CLEAR.strip()) is False and len(control.CLEAR) > 0, True)
    check("and what it writes is not read as a payload",
          control.looks_like_payload(control.CLEAR), False)

    print("\nwhat the launcher did with what we stored")
    argv = ["--remote-debugging-port=9222", "--enable-automation",
            "--renderer-cmd-prefix=/bin/sh /f"]
    check("a switch that arrived whole says so",
          control.how_it_split("--renderer-cmd-prefix='/bin/sh /f' ;x", argv),
          [("--renderer-cmd-prefix='/bin/sh /f'", "whole")])
    check("quotes kept, then split, is the fatal one",
          control.how_it_split("--renderer-cmd-prefix='/bin/sh /f' ;x",
                               ["--renderer-cmd-prefix='/bin/sh", "/f'"]),
          [("--renderer-cmd-prefix='/bin/sh /f'", "quoted")])
    check("quotes dropped and the tail lost is another",
          control.how_it_split("--renderer-cmd-prefix='/bin/sh /f' ;x",
                               ["--renderer-cmd-prefix=/bin/sh", "/f"]),
          [("--renderer-cmd-prefix='/bin/sh /f'", "split")])
    check("and a switch this firmware threw away says that",
          control.how_it_split("--renderer-cmd-prefix='/bin/sh /f' ;x",
                               ["--remote-debugging-port=9222"]),
          [("--renderer-cmd-prefix='/bin/sh /f'", "missing")])
    check("with nothing to compare, nothing is claimed",
          control.how_it_split("--x=1 ;y", []), [])

    print("\nthe hub's own record of the children it launched")
    from liberace.engine import job as _j
    stock = ["WALE (1) - CEF : , args: /usr/bin/wal-e --wae_id=_WALE_",
             "WALE (2) - CEF : zygote, args: /usr/bin/wal-e --type=zygote",
             "WALE (3) - CEF : gpu-process, args: /proc/self/exe --type=gpu-process"]
    # Measured on K0008009: with no switches of ours but the debugging port it
    # rendered our page and announced no renderer at all, because a browser
    # that forks them from its zygote never re-execs them. So the same silence
    # means opposite things depending on whether anything was drawn.
    check("no renderer line and a drawn page means no prefix was applied",
          any("no renderer command prefix was applied" in l
              for l in _j.child_report(stock, rendered=True)), True)
    check("no renderer line and nothing drawn means none got that far",
          any("none got far enough" in l
              for l in _j.child_report(stock, rendered=False)), True)
    check("and with no telling, it says it either way",
          any("look like" in l for l in _j.child_report(stock)), True)

    # The two launcher scripts, as the browser read them off the two units.
    # WAE 67 keeps the switch file at a name that says nothing about
    # switches, devtools or flags, and a filter on those words rejected it -
    # so the tool went on telling that unit shell to run a file it does not
    # have, for four days, with nothing in any log to show it.
    print("\nwhere a firmware keeps its switch file")
    wae72 = (
        "  start)" + chr(10) +
        "       if [ -r " + chr(34) + "/usr/dolby/data/poweruser/flag_devtools"
        + chr(34) + " ]; then" + chr(10) +
        "              /usr/bin/xinit /usr/bin/vh-x-session &" + chr(10) +
        "  stop)" + chr(10) +
        "        if [ -r " + chr(34) + "/tmp/wale.pid" + chr(34) + " ]; then"
        + chr(10))
    wae67 = wae72.replace("/usr/dolby/data/poweruser/flag_devtools",
                          "/usr/dolby/data/cef_init")
    check("WAE 72 launcher names its own switch file",
          peek.switch_file_from_script(wae72),
          "/usr/dolby/data/poweruser/flag_devtools")
    check("WAE 67 calls it cef_init and names it just as plainly",
          peek.switch_file_from_script(wae67), "/usr/dolby/data/cef_init")
    check("the pid file the stop branch tests is never taken for it",
          "wale.pid" in (peek.switch_file_from_script(wae67) or ""), False)
    check("and a script with nothing but that test names nothing",
          peek.switch_file_from_script(
              "  if [ -r " + chr(34) + "/tmp/wale.pid" + chr(34) + " ]; then"),
          None)
    listing = ["Name" + chr(9) + "Size" + chr(9) + "Date Modified",
               "[parent directory]",
               "cache/" + chr(9) + chr(9) + "12/8/26",
               "cef_init" + chr(9) + "79 B" + chr(9) + "12/8/26",
               "trusted_ca_certs.pem" + chr(9) + "51.9 kB" + chr(9) + "12/7/26",
               "syslog_server" + chr(9) + "16 B" + chr(9) + "12/8/26"]
    cand = peek.worth_reading(listing)
    check("every file in a listing is a candidate, cef_init included",
          "cef_init" in cand, True)
    check("a likely name is read first", cand[0], "cef_init")
    check("an unlikely one is still read", "syslog_server" in cand, True)
    check("a directory is not offered as a file",
          "cache" in cand or "cache/" in cand, False)
    check("nor a 51 kB certificate", "trusted_ca_certs.pem" in cand, False)
    check("nor the listing own header", "Name" in cand, False)
    check("the two paths are not the same string",
          control.CEF_INIT == control.FLAG_PATH, False)
    pay = control.payload("10.0.0.1", 8399, flag_path=control.CEF_INIT)
    check("a payload hands its shell the path it was given",
          "--browser-subprocess-path=%s" % control.CEF_INIT in pay, True)
    check("and never the other generation path",
          control.FLAG_PATH in pay, False)

    # WAE 67 ships no interpreter at all, and the agent and the whole flash
    # chain are Python. The unit tries its own first, because that is what
    # is proven on WAE 72, and borrows the one in this tool only if there
    # is none.
    print("\nthe Python a firmware with none borrows")
    sc = control.run_script("10.0.0.1", 8399)
    check("it tries the unit own Python first",
          sc.index("command -v $p") < sc.index("/m/nopython"), True)
    check("then downloads the one this tool carries",
          "/p || { hit /m/nopythondl" in sc, True)
    check("unpacks it with gzip piped into tar, for a busybox whose own "
          "tar cannot read a compressed archive",
          "gzip -dc" in sc and "tar xf - -C" in sc, True)
    check("with its own tar -z as the second try",
          "tar xzf" in sc, True)
    # The hub has no /lib64, and a portable CPython names
    # /lib64/ld-linux-x86-64.so.2 as its ELF interpreter - so exec fails with
    # ENOENT and the shell says "No such file or directory" about a file that
    # is plainly there. K0008009's loader is /lib/ld-linux-x86-64.so.2 and its
    # glibc is 2.24, well past the 2.17 this build needs.
    check("it finds the loader this firmware has, not the one in the binary",
          "for L in /lib64/ld-linux-x86-64.so.2 /lib/ld-linux-x86-64.so.2; do"
          in sc, True)
    check("and runs the agent through it",
          "$LD %s %s" % (control.PY_BIN, control.AGENT_PATH) in sc, True)
    check("the interpreter is never started without it",
          [l for l in sc.splitlines()
           if control.PY_BIN in l and "-c" in l and "$LD" not in l], [])
    # The launcher kills a renderer that takes too long and the next one
    # re-runs this script from the top. Downloading ten megabytes again
    # could never finish inside that window.
    check("a second renderer does not download it again",
          "if [ ! -x %s ]; then" % control.PY_BIN in sc, True)
    check("but one an earlier run left has to answer before it is reused",
          sc.index("! $LD %s -c" % control.PY_BIN)
          < sc.index("if [ ! -x %s ]; then" % control.PY_BIN), True)
    check("and is thrown away if it does not",
          "&& rm -rf %s" % control.PY_DIR in sc, True)
    # K0008009 fetched it six times at once and what came out did not run:
    # the browser starts every renderer and the GPU process together and each
    # one runs this script, so six downloads of ten megabytes and six unpacks
    # of thirty went into the same tmpfs in the same second.
    check("exactly one of them may fetch it, and mkdir is the lock",
          "if mkdir %s 2>/dev/null; then" % control.PY_LOCK in sc, True)
    check("the others hand back to the browser rather than queue",
          "rmdir %s 2>/dev/null; exit 0" % control.PY_LOCK in sc, True)
    check("a winner that died does not keep the lock for ever",
          sc.count("rmdir %s" % control.PY_LOCK) >= 3, True)
    check("the tarball is unpacked beside the target, never into it",
          "T=%s.new" % control.PY_DIR in sc, True)
    check("and is moved into place only once it has been seen to run",
          sc.index('-c ""') < sc.index("mv $T %s" % control.PY_DIR), True)
    check("a torn unpack is told apart from one that will not run",
          "[ -f $B ] && hit /m/pythonbroke?"
          " || hit /m/nounpack?" in sc.replace("$(why %s)" % control.PY_ERR, ""),
          True)
    # The unpack has to survive a firmware where gzip and tar are applets
    # inside busybox with no symlink for either in PATH. An applet being
    # compiled in is not the same as its name resolving - the download chain
    # learned that when one missing `busybox wget` made a whole run silent -
    # and this is the step the unit with no interpreter of its own depends on.
    unpack = [ln.strip() for ln in sc.splitlines()
              if control.PY_TGZ in ln and "-C $T" in ln]
    check("there is more than one way to unpack", len(unpack) >= 4, True)
    check("busybox's own applets are among them",
          sum(1 for ln in unpack if ln.count("busybox") >= 1) >= 2, True)
    # Each attempt guarded on the file, never chained on the one before it.
    # A pipeline reports the status of its LAST command, so with no gzip in
    # PATH `gzip -dc | tar xf -` is a tar reading an empty pipe - which exits
    # 0 on busybox - and an `||` chain would stop there having extracted
    # nothing. Proven with a real tarball and a PATH holding only busybox.
    check("every attempt is guarded on whether the file is there yet",
          all(ln.startswith("[ -f $B ] ||") for ln in unpack), True)
    check("and none of them is chained on the exit status of another",
          any("2>/dev/null ||" in ln for ln in unpack), False)
    check("the interpreter's path inside the unpack is named once",
          sc.count("B=$T/python/bin/python3.11"), 1)
    # The firmware's own sentence about it, carried in the marker: on the unit
    # that needs the interpreter this tool sends, its browser has no page to
    # read the file with, so this is the only account of why it would not run.
    check("and the firmware's own words come back with the marker",
          sc.count("$(why %s)" % control.PY_ERR), 4)
    check("the agent's own stderr goes to the same file",
          "/tmp/.dvh-agent 2>%s" % control.PY_ERR in sc, True)
    check("and nothing but letters, digits and ._- travels in a URL",
          "tr -c 'A-Za-z0-9._-' '_'" in sc, True)
    forced = control.run_script("10.0.0.1", 8399, bring_python=True)
    check("forced, it does not look for the unit own Python",
          "command -v $p" in forced, False)
    check("nor claim the unit has none",
          "hit /m/nopython" in forced.splitlines(), False)
    check("but still sends and runs ours",
          "/m/ourpython" in forced and control.PY_BIN in forced, True)
    check("the Python it carries is pinned by hash",
          control.HUB_PYTHON in blobs.SHA256, True)
    # glibc writes its own version into the name of its library, and that
    # decides whether the carried build runs at all: it needs 2.17, and the
    # firmware with no Python of its own is also the oldest one there is.
    lib = ("Name" + chr(9) + "Size" + chr(9) + "Date" + chr(10)
           + "ld-2.26.so" + chr(9) + "170 kB" + chr(10)
           + "libc-2.26.so" + chr(9) + "1.9 MB" + chr(10)
           + "libm-2.26.so" + chr(9) + "1.2 MB")
    check("a unit's glibc is read out of its own library name",
          peek.glibc_version({"/lib/": lib}), (2, 26))
    check("and nothing is claimed when the listing was not read",
          peek.glibc_version({}), None)
    check("an old one is reported as the number it is",
          peek.glibc_version({"/lib/": "libc-2.9.so" + chr(9) + "1 MB"}), (2, 9))
    check("the listing it reads is one peek asks for",
          "/lib/" in peek.DEFAULT, True)

    # A unit says for itself that this tool unlocked it, so a scan can tell
    # a done one from a stock one with no credentials and no shell. The
    # field is one of four the firmware publishes for a deployment to use
    # as it likes: empty on a stock unit, no reboot to change, and it
    # survives one - all measured on K0008009.
    print("\nthe mark a unit carries once it is unlocked")
    check("the field is one the firmware offers for this",
          dapi.MARK_FIELD.startswith("Dvms.Custom.Parameter"), True)
    mark = dapi.MARK_PREFIX + " 2026-12-08 0.1.42"
    unit = {"host": "192.0.2.9", "model": "VPU9000", "serial": "K0000009",
            "serial_id": 9, "mac": "00:d0:46:00:00:09", "ports": [443]}
    check("a scan line says so when a unit is marked",
          "ALREADY UNLOCKED (2026-12-08)" in ident.describe(
              dict(unit, mark=mark)), True)
    check("and says nothing about it when a unit is not",
          "ALREADY UNLOCKED" in ident.describe(dict(unit)), False)
    check("the date comes out on its own for a narrow column",
          ident.mark_date(mark), "2026-12-08")
    # That field belongs to whoever owns the unit. Something else in it is
    # somebody else's data and must never read as "this one is done".
    _was_read = dapi.read_mark
    try:
        dapi.read_mark = lambda host, timeout=6.0: "ACME asset 41277"
        check("another deployment's value is not read as our mark",
              ident.unlock_mark("192.0.2.9"), None)
        dapi.read_mark = lambda host, timeout=6.0: mark
        check("and ours is", ident.unlock_mark("192.0.2.9"), mark)
        dapi.read_mark = lambda host, timeout=6.0: None
        check("a unit that says nothing is not claimed either way",
              ident.unlock_mark("192.0.2.9"), None)
    finally:
        dapi.read_mark = _was_read

    # The hub answers a write before it applies it, and a connection opened
    # straight afterwards is served the object list from before it - so one
    # read back says the write failed when it did not. Measured on
    # K0008009, where it cost a wrong conclusion about a cleared field.
    class LaggingHub:
        applied = ""
        reads = 0

        def __init__(self, host, timeout=8.0):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def set_value(self, name, value, must=True):
            LaggingHub.pending = value

        def value(self, name):
            LaggingHub.reads += 1
            if LaggingHub.reads == 1:
                return LaggingHub.applied       # the stale snapshot
            return LaggingHub.pending

    _was_dapi, _was_sleep = dapi.Dapi, dapi.time.sleep
    try:
        dapi.Dapi = LaggingHub
        dapi.time.sleep = lambda n: None
        check("a write is believed once it reads back, not on the first try",
              dapi.write_mark("192.0.2.9", mark), mark)
        check("and the stale read alone was not taken as a failure",
              LaggingHub.reads > 1, True)
    finally:
        dapi.Dapi, dapi.time.sleep = _was_dapi, _was_sleep

    # The end of a run has to look like the end. What it used to finish on
    # was a note about where the backup had been put.
    said = []
    _log.add_listener(lambda tag, body: said.append(body))
    _log.banner("PROCESS DONE - BIOS UNLOCKED", "192.0.2.9  K0000009")
    check("a banner is ruled above and below",
          said[0].startswith("=") and said[-1].startswith("="), True)
    check("the rule is as wide as the widest line it holds",
          len(said[0]), len("PROCESS DONE - BIOS UNLOCKED") + 2)
    check("and it says what happened",
          any("PROCESS DONE - BIOS UNLOCKED" in l for l in said), True)
    # Being able to say which of these it was is the whole point: three of
    # them are the tool to fix and one is the unit.
    for mark in ("nopythondl", "gotpython", "nounpack", "ourpython",
                 "pythonbroke"):
        check("the %s marker has something to say" % mark,
              bool(control.STAGE_SAYS.get(mark)), True)
    ran = stock + ["WALE (4) - CEF : renderer, args: /usr/bin/wal-e "
                   "--type=renderer --no-zygote --lang=en-US"]
    check("and a renderer with --no-zygote says the prefix was accepted",
          any("--no-zygote" in l for l in _j.child_report(ran)), True)
    check("which is not said about a renderer that was forked",
          any("--no-zygote" in l
              for l in _j.child_report(stock, rendered=True)), False)
    check("the browser itself is counted as the browser",
          sorted(_j.child_launches(ran)),
          ["browser", "gpu-process", "renderer", "zygote"])
    check("a log with none of those lines claims nothing",
          _j.child_report(["nothing to see"]), [])

    print("\nreading a file off a unit through its browser")
    from liberace.engine import peek as _pk
    js = _pk.READ_JS % {"path": "/usr/bin/wal-e", "name": "wal-e",
                        "server": "10.0.0.1", "port": 8399}
    check("the page is told which file to read",
          "file:///usr/bin/wal-e" in js, True)
    check("and where to post it", "http://10.0.0.1:8399/upload/wal-e" in js, True)
    # A cross-origin POST from a file:// page is refused unless it asks for no
    # cors at all - measured: XHR fires onerror and a plain fetch throws
    # TypeError: Failed to fetch, and nothing reaches the server.
    check("the post asks for no cors, which is the only form that is sent",
          "mode:'no-cors'" in js, True)
    check("the bytes are kept on the page for the protocol to carry back",
          "window.__c" in js and "btoa" in js, True)
    check("the switch that lets a page read the unit is not in the payload",
          control.FILE_ACCESS in control.payload("10.0.0.1", 8399), False)
    # It IS in every probe round, because the binaries have to come back in
    # the same run: a second command against the same unit waits three
    # minutes for the hub to release the session the first one used.
    from liberace.engine import probe as _pb
    check("but it is in the probe's rounds, so one run gets the binaries too",
          control.FILE_ACCESS in _pb.switches((), "/f", "10.0.0.1", 8399,
                                              name="plain"), True)
    # Git Bash rewrites an argument that starts with a slash, so the unit is
    # asked for C:/Program Files/Git/usr/bin/wal-e and says nothing useful.
    check("a path a Windows shell has rewritten is caught here",
          _pk.mangled("C:/Program Files/Git/usr/bin/wal-e"), True)
    check("and a real one is not", _pk.mangled("/usr/bin/wal-e"), False)
    check("nor is a relative one let through", _pk.mangled("usr/bin/wal-e"), True)

    print("\nthe script the switch fetches, where length does not matter")
    sc = control.run_script("10.0.0.1", 8399)
    for piece in ("/m/here", "http://10.0.0.1:8399", "get $A /a",
                  "/m/fetched", "/m/nopython", "python3", "command -v"):
        if piece not in sc:
            FAILED.append("script missing %s" % piece)
    print("  ok    script fetches the agent, marks its progress, hunts a python")
    # The browser starts its GPU process and its renderers together and every
    # one of them runs this script - three of each, measured on K0008009 on
    # 2026-12-09 - so they were all writing the one agent path at the same
    # moment and then running whatever that file had become.
    check("the agent is downloaded to a name of its own",
          "A=/tmp/.dvh-agent.$$" in sc, True)
    check("and moved into place, which is atomic",
          "mv -f $A /tmp/.dvh-agent" in sc, True)
    check("so nothing ever writes the path it is run from",
          "get /tmp/.dvh-agent /a" in sc, False)
    # Every download in the script went through `busybox wget` as well,
    # including the first marker, so a unit without it could not even say it
    # had got there.
    for way in ("busybox wget", "wget -T3 -qO", "/dev/tcp", "curl",
                "python3 -c"):
        if way not in sc:
            FAILED.append("the script cannot download with %s" % way)
    check("and each attempt has to have produced something",
          sc.count('[ -s "$1" ]'),
          len(control.FETCHERS) - len(control.EXITS_ON_FAIL))
    # A failed `exec` redirection exits the shell rather than returning, so
    # inside `get()` it would take the script with it and nothing after it
    # would run. The subshell form is what belongs in a file.
    for way in control.EXITS_ON_FAIL:
        bare = control.FETCHERS[way] % {"out": '"$1"', "path": '"$2"',
                                        "host": "10.0.0.1", "port": 8399,
                                        "url": "http://10.0.0.1:8399"}
        check("the script does not download with %s, which would exit it" % way,
              bare in sc, False)
    check("the script tries more than one python", sc.count("for p in"), 1)
    check("and says so when it finds none", "/m/nopython" in sc, True)

    print("reading the hub back")
    # epsh breaks the echo of a long command wherever it likes, and the prompt
    # can turn up inside it; the body must still come out clean
    cmd = "devtools show-cmdline-switch"
    wrapped = "devtools show-cmd\nline-switch\nCustom command line switches:\n--x=1\n"
    check("wrapped echo stripped",
          epsh.Session._strip_echo(epsh.Session, wrapped, cmd),
          "Custom command line switches:\n--x=1\n")
    check("switch value", job._switch_value("Custom command line switches:\n--x=1 --y=2"),
          "--x=1 --y=2")
    check("switch value, none set", job._switch_value("Custom command line switches:"), "")

    print("provisioning identity")
    seen = provision.Seen()
    h = seen.note("1.2.3.4",
                  "DolbyVoiceHub_SN:K0002213;MAC:00:d0:46:0e:0e:7e;"
                  "VERSION:5.0.3.436;MODEL:VPU9000", "/dvcp-00d0460e0e7e.cfg")
    check("serial from User-Agent", h.get("serial"), "K0002213")
    check("version from User-Agent", h.get("software"), "5.0.3.436")
    h2 = provision.Seen().note("1.2.3.5", "", "/dvcp-00d0460e0e7e.cfg")
    check("mac from the request path", h2.get("mac"), "00:d0:46:0e:0e:7e")
    h3 = provision.Seen().note("1.2.3.6", "curl/7.1", "/")
    check("not a hub", h3.get("serial"), None)

    print("SPI writer")
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "dvhlib"))
    hub_spi = _hub_module("spi.py")
    # FGO is bit 16, FCYCLE is four bits at 17 (2 = write), FDBC is six bits at 24
    check("write cycle word, 1 byte",
          hub_spi.FGO | hub_spi.CYCLE_WRITE | ((1 - 1) << 24), 0x00050000)
    check("write cycle word, 64 bytes",
          hub_spi.FGO | hub_spi.CYCLE_WRITE | ((64 - 1) << 24), 0x3F050000)
    check("read cycle word, 64 bytes",
          hub_spi.FGO | hub_spi.CYCLE_READ | ((64 - 1) << 24), 0x3F010000)
    check("status bits are the low word",
          (hub_spi.FDONE | hub_spi.FCERR | hub_spi.AEL) < 0x10000, True)
    check("FLOCKDN is bit 15", hub_spi.FLOCKDN, 1 << 15)
    pf = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_t.patch")
    with open(pf, "w", newline="\n") as f:
        f.write("# a comment\n\n0x0a013d3 0x01 0x00\n0xa020d7 0xd3 0x53   # trailing\n")
    try:
        check("patch file parsing", hub_spi.load_patch(pf),
              [(0xA013D3, 1, 0), (0xA020D7, 0xD3, 0x53)])
    finally:
        os.unlink(pf)

    print("DNS")
    d = provision.Dns.__new__(provision.Dns)
    d.advertise, d.http_port = "10.0.0.1", 80

    def query(name, qtype):
        q = b"\x12\x34" + b"\x01\x00" + b"\x00\x01\x00\x00\x00\x00\x00\x00"
        return q + provision.Dns._encode(name) + struct.pack(">HH", qtype, 1)

    a = d.answer(query("prov.dvh.local", 1))
    check("A answer count", struct.unpack(">H", a[6:8])[0], 1)
    check("A answer address", a[-4:], bytes([10, 0, 0, 1]))
    srv = d.answer(query("_dcc._tcp.dvh.local", 33))
    check("SRV answer count", struct.unpack(">H", srv[6:8])[0], 1)
    check("SRV names our port", struct.pack(">H", 80) in srv, True)
    aaaa = d.answer(query("prov.dvh.local", 28))
    check("AAAA gets no bogus A record", struct.unpack(">H", aaaa[6:8])[0], 0)

    print("DHCP: Dolby addresses only")
    d = provision.Dhcp.__new__(provision.Dhcp)
    d.advertise, d.pool, d.netmask = "10.0.0.1", "10.0.0.50", "255.255.255.0"
    d.router, d.domain, d.http_port, d.lease = "10.0.0.1", "dvh.local", 80, 3600
    d.oui, d.offered = provision.DOLBY_OUI, {}

    def discover(mac):
        pkt = bytearray(240)
        pkt[0] = 1
        pkt[28:34] = bytes(int(x, 16) for x in mac.split(":"))
        pkt[236:240] = provision.Dhcp.MAGIC
        pkt += bytes([53, 1, 1]) + b"\xff"
        return bytes(pkt)

    reply, mac = d.build(discover("00:d0:46:0e:0e:7e"))
    check("answers a Dolby address", reply is not None, True)
    check("offer carries our address", reply[20:24], bytes([10, 0, 0, 1]))
    check("offer carries the lease address", reply[16:20], bytes([10, 0, 0, 50]))
    check("offer names the domain", b"dvh.local" in reply, True)
    other, _ = d.build(discover("00:11:22:33:44:55"))
    check("ignores everything else", other, None)
    check("ignores a non-DHCP packet", d.build(b"\0" * 240)[0], None)

    for dump in dumps:
        print("fix on %s" % os.path.basename(dump))
        with open(dump, "rb") as f:
            data = f.read()
        img, patch, counts, log = flash.compute_patch(data)
        check("every change clears bits only",
              all(img[o] & ~old == 0 for o, old, new in patch), True)
        check("every change is inside the BIOS region",
              all(o >= 0xA00000 for o, _, _ in patch), True)
        check("patch matches the image",
              all(img[o] == new for o, _, new in patch), True)
        print("  ..    %d bytes, sha256 %s" % (len(patch), flash.sha(bytes(img))[:16]))

    print("SMM Communication ACPI table (the real 66 bytes off the hub)")
    # the whole channel stayed silent until this was parsed properly: offset 52
    # is a UINT16 DataOffset, not the SMI number, and the contents begin where
    # it points. Reading the SMI number at 52 gave 0x36, which is just 54.
    raw = bytes.fromhex(
        "5545464942000000010e494e54454c2045444b3220202020020000002020202013000001"
        "e2d88ec6c69dbd4c9d94db65acc5c33236000100000000c0fa8c00000000")
    sw, ptr, d = hub_smm.parse_table(raw)
    check("table length", len(raw), 66)
    check("DataOffset", struct.unpack_from("<H", raw, 52)[0], 54)
    check("SwSmiNumber is 1, not 0x36", sw, 1)
    check("buffer pointer", ptr, 0x8CFAC000)

    print("NVRAM SMM handler request layout")
    # the handler reads the GUID at 0x08, attributes at 0x18, the name size at
    # 0x20, the data size at 0x28, then the name and the data from 0x30
    name, data = "Setup", b"\xaa\xbb\xcc"
    wname = name.encode("utf-16-le") + b"\0\0"
    p = (struct.pack("<Q", hub_smm.NV_SET_VARIABLE)
         + hub_smm.guid_bytes(ident_guid := "EC87D643-EBA4-4BB5-A1E5-3F3E36B20DA9")
         + struct.pack("<II", 3, 0)
         + struct.pack("<QQ", len(wname), len(data)) + wname + data)
    check("total size is 0x30 + name + data", len(p), 0x30 + len(wname) + len(data))
    check("command at 0x00", struct.unpack_from("<Q", p, 0)[0], hub_smm.NV_SET_VARIABLE)
    check("guid at 0x08", hub_smm.guid_text(p[8:24]), ident_guid)
    check("attributes at 0x18", struct.unpack_from("<I", p, 0x18)[0], 3)
    check("name size at 0x20", struct.unpack_from("<Q", p, 0x20)[0], 12)
    check("data size at 0x28", struct.unpack_from("<Q", p, 0x28)[0], 3)
    check("name at 0x30", p[0x30:0x30 + 12].decode("utf-16-le"), "Setup\0")
    check("name ends in a NUL word", struct.unpack_from("<H", p, 0x30 + 12 - 2)[0], 0)
    check("data follows the name", p[0x30 + 12:], data)
    check("QueryVariableInfo is exactly 0x28",
          len(struct.pack("<QIIQQQ", hub_smm.NV_QUERY_INFO, 7, 0, 0, 0, 0)), 0x28)
    # a reply buffer that nobody touched must not read as EFI_SUCCESS
    req, _ = hub_smm.var_request(hub_smm.F_GET_VARIABLE, "SecureBoot",
                                 hub_smm.GLOBAL_VARIABLE_GUID, data_size=1)
    check("an untouched reply is not SUCCESS",
          struct.unpack_from("<Q", req, 8)[0] != 0, True)

    print()
    if FAILED:
        print("%d FAILED: %s" % (len(FAILED), ", ".join(FAILED)))
        return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
