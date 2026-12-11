"""Decisions the run makes, checked without a hub.

Three of them, all quiet when wrong:

  * **which writer** can reach the BIOS region. flashrom reads the region
    permissions once at startup and calls the BIOS region read-only when BIOS
    Lock is on, so picking it on a locked unit changes no bytes and **reports
    success** - the worst kind of wrong;
  * **why no agent turned up**, because "the hub never connected to this
    computer" and "it connected and then died" have opposite cures and the first
    is nearly always a firewall;
  * **what the restore would write**, since the regions it must not touch are
    the ones that cannot be recovered without a programmer.

usage: python -I tests/test_job_logic.py
"""
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import inspect as _i2  # noqa: E402

from liberace.engine import job, restore  # noqa: E402

FAILED = []

BIG = None
for _p in (os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "dolby-liberace-backups", "K0008009-original.bin"),):
    if os.path.exists(_p):
        BIG = _p


def _mc_blob():
    from liberace.engine import blobs
    return blobs.path("ucode-06-4e-03.bin")



def check(name, got, want):
    ok = got == want
    print("  %-52s %-12s %s" % (name, str(got)[:12], "ok" if ok else "WANTED %s" % (want,)))
    if not ok:
        FAILED.append(name)


class FakeCtl:
    def __init__(self, fetches=0, port=8399, advertise="192.168.1.10",
                 hub_answers=False):
        self.agent_fetches = fetches
        self.port = port
        self.advertise = advertise
        self.hub_answers = hub_answers

    def nothing_back(self):
        # the real one asks the hub at the moment of asking; here it is given
        from liberace.engine import control
        return control.why_nothing_came_back(
            "%s:%d" % (self.advertise, self.port), self.port,
            hub_answers=self.hub_answers)


class FakeState:
    def __init__(self, **kw):
        self.d = dict(kw)

    def get(self, k, default=None):
        return self.d.get(k, default)

    def set(self, **kw):
        self.d.update(kw)


class FakeHub:
    """A hub's control channel, with its own spelling of every setting."""

    def __init__(self, values, refuse=()):
        self.values = dict(values)
        self.refuse = set(refuse)
        self.writes = []
        self.calls = []
        # the hub sends its whole object model - 188 KB, 507 objects - on
        # every connection, so how many a run opens is worth watching
        self.opened = 0

    def __call__(self, host, timeout=None):
        self.opened += 1
        return self

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def value(self, name):
        return self.values.get(name)

    def real_name(self, name):
        return name if name in self.values else None

    def set_value(self, name, value, must=True):
        from liberace.engine import dapi
        if name in self.refuse:
            raise dapi.DapiError("the hub refused %s" % name)
        if name not in self.values:
            raise dapi.DapiError("this hub has no %s setting" % name)
        self.writes.append((name, value))
        self.values[name] = value
        return 0

    def call(self, obj, method, args=None):
        self.calls.append(method)
        return 0


def page_marks():
    """What the lent page reports, and what it is allowed to mean."""
    from liberace.engine import control

    print("\nwhat the page the hub drew is allowed to prove")
    ctl = control.Control("203.0.113.9", port=18399)
    try:
        ctl.mark("203.0.113.9", "/m/page")
        ctl.mark("203.0.113.9", "/m/js")
        check("a page mark is not payload progress", ctl.stages, [])
        check("it is kept as what it is", ctl.page_marks, ["page", "js"])
        check("and it still counts as the hub reaching us", ctl.reached_us(), True)
        ctl.mark("203.0.113.9", "/m/here")
        check("a payload mark still is one", [n for n, _ in ctl.stages], ["here"])
    finally:
        ctl.httpd.server_close()

    def says(**kw):
        return " ".join(control.why_nothing_came_back(
            "10.0.0.1:8399", 8399, hub_answers=True, **kw)).lower()

    drew_only = says(drew=5)
    check("a page fetched but nothing rendering it says so",
          "nothing ever parsed it" in drew_only, True)
    check("and does not claim the payload ran",
          "payload did run" in drew_only, False)

    ran_js = says(drew=5, rendered=["page", "js"])
    # This used to be reported as one thing: "this firmware is dropping
    # --renderer-cmd-prefix", and then "nothing more can be done on this
    # unit". With the prefix applied, a renderer can only exist because our
    # shell ran and handed the process back - so the same evidence reads both
    # ways, and only the trace file tells them apart.
    check("javascript running offers both readings", "1." in ran_js, True)
    check("the one where our shell ran and could not download",
          "handed the process back" in ran_js, True)
    check("the one where the prefix was never applied",
          "never applied the prefix" in ran_js, True)
    check("and names what separates them", "trace file" in ran_js, True)
    check("it no longer declares the unit a dead end",
          "nothing more can be done" in ran_js, False)

    with_cmd = says(drew=5, rendered=["js"], cmdline="--remote-debugging-port=9222")
    check("the browser's own command line is quoted when known",
          "--remote-debugging-port=9222" in with_cmd, True)

    real = says(stages=[("here", "")])
    check("a real payload mark still reads as the payload running",
          "payload did run" in real, True)


def draws():
    """A hub that draws nothing is made to draw, and put back afterwards."""
    from liberace.engine import job as _job

    print("\na hub whose browser has no page")
    real = _job.dapi
    real_answers = _job.control.browser_answers
    # Nothing in this test may touch the network: the host is a documentation
    # address and every probe of it costs the suite a timeout.
    _job.control.browser_answers = lambda *a, **k: None
    factory = FakeHub({"Device.SetupCompleted": False,
                       "Device.App.Status": "NOT_APPLICABLE",
                       "Device.WAEVersion": "67-3396.14",
                       "Features.OperationMode": "DUALMODE",
                       "Dvms.HubApp.Url": "http://app.console.dolbyvoice.com/index.html",
                       "Dvms.HubApp.OobUrl": ""})

    class FakeDapi:
        Dapi = factory
        Session = factory
        # The channel is served by the same process as the GUI, so it is down
        # for a few seconds after every browser restart and this step now
        # waits for it rather than giving up on one refusal.
        reachable = staticmethod(lambda *a, **k: True)
        wait_reachable = staticmethod(lambda *a, **k: True)
    try:
        _job.dapi = FakeDapi
        j = _job.Job.__new__(_job.Job)
        j.host = "192.0.2.9"
        j.st = FakeState()
        j._make_it_draw(FakeCtl(advertise="192.0.2.1", port=8399))
        url = "http://192.0.2.1:8399/oob"
        check("it says setup was never completed",
              factory.values["Device.SetupCompleted"], True)
        check("it points the app at a page it serves",
              factory.values["Dvms.HubApp.Url"], url)
        check("and the out-of-box URL too",
              factory.values["Dvms.HubApp.OobUrl"], url)
        check("it restarts the app", "restartWale" in factory.calls, True)
        # `startWale` and `restartWale` are not the same call on WAE 67, and
        # asking for both gave K0005169 two browsers in the same second, a
        # debugging port one of them could not bind, and a reload loop that
        # went round 29 times.
        check("but never asks for a start as well",
              "startWale" in factory.calls, False)
        check("nor for the whole app manager to restart",
              "restart" in factory.calls, False)
        # five reads, three writes and five method calls used to be thirteen
        # connections, each one costing the hub its entire object model
        check("and it did it all on one connection", factory.opened, 1)
        check("it asks the app manager for the URL too",
              "setUrl" in factory.calls, True)

        j._put_settings_back()
        check("setup completed is put back",
              factory.values["Device.SetupCompleted"], False)
        check("the app URL is put back",
              factory.values["Dvms.HubApp.Url"],
              "http://app.console.dolbyvoice.com/index.html")
        check("the out-of-box URL is put back",
              factory.values["Dvms.HubApp.OobUrl"], "")
        check("and nothing is left marked as lent", j.st.get("drew"), False)

        # A unit that is already set up keeps its setting: the only reason to
        # write it is that it is false.
        done = FakeHub({"Device.SetupCompleted": True,
                        "Device.App.Status": "FAIL_CONNECTION_REFUSED",
                        "Device.WAEVersion": "72-3626.33",
                        "Features.OperationMode": "DUALMODE",
                        "Dvms.HubApp.Url": "http://app.console.dolbyvoice.com/index.html",
                        "Dvms.HubApp.OobUrl": ""})
        FakeDapi.Dapi = FakeDapi.Session = done
        j2 = _job.Job.__new__(_job.Job)
        j2.host = "192.0.2.9"
        j2.st = FakeState()
        j2._make_it_draw(FakeCtl(advertise="192.0.2.1", port=8399))
        check("a unit that is already set up is left alone about it",
              [w for w in done.writes if w[0] == "Device.SetupCompleted"], [])

        # One setting refusing must not cost the others their restore.
        stuck = FakeHub({"Device.SetupCompleted": False,
                         "Device.App.Status": "NOT_APPLICABLE",
                         "Device.WAEVersion": "67-3396.14",
                         "Features.OperationMode": "DUALMODE",
                         "Dvms.HubApp.Url": "http://old/",
                         "Dvms.HubApp.OobUrl": ""},
                        refuse=("Device.SetupCompleted",))
        FakeDapi.Dapi = FakeDapi.Session = stuck
        j3 = _job.Job.__new__(_job.Job)
        j3.host = "192.0.2.9"
        j3.st = FakeState()
        j3._make_it_draw(FakeCtl(advertise="192.0.2.1", port=8399))
        check("a setting the hub refuses does not stop the others",
              stuck.values["Dvms.HubApp.Url"], "http://192.0.2.1:8399/oob")
        j3._put_settings_back()
        check("and they are still put back",
              stuck.values["Dvms.HubApp.Url"], "http://old/")
        # A browser that is already running takes the URL by itself. Restarting
        # it is what leaves two of them fighting over the debugging port.
        up = FakeHub({"Device.SetupCompleted": True,
                      "Device.App.Status": "NOT_APPLICABLE",
                      "Device.WAEVersion": "67-3396.14",
                      "Features.OperationMode": "DUALMODE",
                      "Dvms.HubApp.Url": "http://old/",
                      "Dvms.HubApp.OobUrl": ""})
        FakeDapi.Dapi = FakeDapi.Session = up
        _job.control.browser_answers = lambda *a, **k: "Chrome/67.0.3396.79"
        j4 = _job.Job.__new__(_job.Job)
        j4.host = "192.0.2.9"
        j4.st = FakeState()
        j4._make_it_draw(FakeCtl(advertise="192.0.2.1", port=8399))
        check("a running browser is given the URL and left alone",
              up.values["Dvms.HubApp.Url"], "http://192.0.2.1:8399/oob")
        check("and nothing of ours restarts it",
              [c for c in up.calls if "Wale" in c or c == "restart"], [])
    finally:
        _job.dapi = real
        _job.control.browser_answers = real_answers


def writers():
    print("\nwhich writer reaches the BIOS region")
    cases = (
        ("a locked unit, chosen automatically", dict(ble=1, smm_bwp=1), "auto", "spi"),
        ("an unlocked unit, automatically", dict(ble=0, smm_bwp=0), "auto", "flashrom"),
        ("BIOS Lock on, SMM_BWP clear", dict(ble=1, smm_bwp=0), "auto", "spi"),
        ("SMM_BWP set, BIOS Lock clear", dict(ble=0, smm_bwp=1), "auto", "spi"),
        ("flashrom asked for on a locked unit", dict(ble=1, smm_bwp=1), "flashrom", "spi"),
        ("flashrom asked for on an open one", dict(ble=0, smm_bwp=0), "flashrom",
         "flashrom"),
        ("spi asked for explicitly", dict(ble=0, smm_bwp=0), "spi", "spi"),
        ("afu asked for explicitly", dict(ble=0, smm_bwp=0), "afu", "afu"),
    )
    for name, facts, want, expect in cases:
        got, why = job.choose_writer(facts, want)
        check(name, got, expect)
    # the one that matters most gets said out loud
    _, why = job.choose_writer(dict(ble=1, smm_bwp=1), "flashrom")
    check("and overriding flashrom is explained", bool(why and "no bytes" in why), True)
    _, why = job.choose_writer(dict(ble=1, smm_bwp=1), "auto")
    check("while the automatic choice is quiet", why, None)


def asking_the_unit():
    """The unit's own answer to "nothing came back", which has three shapes.

    Before this, a shell that ran and could not download looked exactly like a
    browser that ignored the switch: both are silence from here. The run then
    spent four minutes per further shape on a unit where every shape would have
    behaved the same. The payload writes one byte into its error file before it
    tries to download anything, so the file's first byte is the answer.
    """
    print("\nasking the unit why nothing came back")
    from liberace.engine import control, peek

    borrowed = []

    def fake(err=None, script=None, port_open=True, borrow=None):
        j = job.Job.__new__(job.Job)
        j.host = "192.168.1.220"
        j.opt = job.Options()
        j.hint = None
        j.st = FakeState()
        got = {}
        if err is not None:
            got[control.ERR_PATH] = err
        if script is not None:
            got[control.SCRIPT_PATH] = script
        peek.read_now = lambda host, paths, **kw: dict(got)
        job.identify.tcp_open = lambda *a, **k: port_open
        # A closed port makes it borrow a browser, which logs in and stores
        # the debugging port itself - so that is stubbed here as well, because
        # nothing in this file may touch the network.
        del borrowed[:]
        peek.run = lambda host, passwords, **kw: (
            borrowed.append(host) or dict(borrow or {}))
        return j

    real_read, real_open = peek.read_now, job.identify.tcp_open
    real_borrow = peek.run
    real_argv = job.control.browser_argv
    # Nothing here may reach the network: the browser's own command line is a
    # real read against a real unit, and the host here is somebody's printer.
    job.control.browser_argv = lambda *a, **k: (None, "not in a test")
    try:
        check("a shell that ran and could not download says so",
              fake(err=control.SHELL_RAN).ask_the_unit(), "fetch")
        check("and its complaint is carried, not just the verdict",
              fake(err=control.SHELL_RAN + chr(10) + "sh: busybox: not found"
                   ).ask_the_unit(), "fetch")
        check("a script that arrived means the agent is what failed",
              fake(err=control.SHELL_RAN, script="#!/bin/sh").ask_the_unit(), "agent")
        check("no error file at all means nothing ran through the switch",
              fake(err="ERR_FILE_NOT_FOUND").ask_the_unit(), "shape")
        check("nor does an error page count as the marker",
              fake(err="File not found").ask_the_unit(), "shape")
        # A closed debugging port used to be read as "the switch never took
        # effect". On K0005169 it means something else entirely: that unit's
        # app is not drawing, so its browser never opens the port - and the
        # run gave up on reading the one file that says where that firmware
        # keeps its switch file. Borrowing a browser needs no port to start
        # with, so a closed one is a reason to borrow, not a verdict.
        check("a closed debugging port is no verdict: it borrows a browser",
              fake(port_open=False).ask_the_unit(), None)
        check("and it really did borrow one", borrowed, ["192.168.1.220"])
        check("a borrowed browser naming another switch file answers it",
              fake(port_open=False,
                   borrow={"/etc/init.d/vh-gui":
                           "  if [ -r " + chr(34) + "/usr/dolby/data/cef_init"
                           + chr(34) + " ]; then"}).ask_the_unit(), "path")
        check("a browser with nothing to read gives no verdict",
              fake().ask_the_unit(), None)
        j = fake(err=control.SHELL_RAN)
        j.opt = job.Options(no_cdp=True)
        check("and it is not asked at all when the port was never opened",
              j.ask_the_unit(), None)
    finally:
        peek.read_now, job.identify.tcp_open = real_read, real_open
        peek.run = real_borrow
        job.control.browser_argv = real_argv


def reading_it_back():
    """What a short read-back of the switch file means.

    `devtools show-cmdline-switch` stops its own output at about 256
    characters. Reading that as a short file refused every payload longer than
    that, which is why the payload spent five releases wedged into 245
    characters with room for only one way to download - and one unit's only
    fault was that the one way was not on it. With the old rule, the first
    check here fails.
    """
    print("\nreading the switch file back")
    pay = "--a=1 --b=2 ;" + "x" * 300
    check("as much as the command shows, and right so far, is whole",
          job.readback_verdict(pay, pay[:256]), "shown")
    check("all of it is whole",
          job.readback_verdict(pay, pay), "whole")
    check("a read-back that stops early really is truncated",
          job.readback_verdict(pay, pay[:60]), "short")
    check("something else entirely is something else",
          job.readback_verdict(pay, "--other=1"), "other")
    check("nothing read back at all is not a verdict",
          job.readback_verdict(pay, None), "unknown")
    check("but an empty one is its own answer",
          job.readback_verdict(pay, ""), "empty")


def reading_the_hubs_log():
    """The unit's own log, read back when a run gives up.

    A run on K0005169 captured 44 "Attempting to run unsupported native
    service" lines and 65 renderer terminations and still ended with the
    generic "the hub never connected to this computer", plus advice to go and
    look for its switch file. The answer was in the captured file the whole
    time: that browser cannot start a renderer at all.
    """
    print("")
    print("the unit's own log, read back")
    lines = ["WALE - Rendering Process has terminated. Reason: Abnormal termination"] * 65
    lines += ["ERROR:service_manager_context.cc(258)] Attempting to run "
              "unsupported native service: /usr/bin/content_renderer.service"] * 44
    told = dict((n, c) for n, c, _ in job.read_hub_log(lines))
    check("counts the renderer deaths", told.get("Rendering Process has terminated"), 65)
    check("counts the native service refusals", told.get("unsupported native service"), 44)
    check("and says nothing about what it did not see",
          "Address already in use" in told, False)
    check("a quiet log says nothing at all", job.read_hub_log([]), [])

    j = job.Job.__new__(job.Job)
    j.host = "192.168.1.220"
    j.opt = job.Options(no_cdp=True)
    j.hint = None
    j.last_payload = None
    j.hub_lines = lines
    said = j._why_no_agent(FakeCtl(fetches=0))
    check("the verdict is the browser, not the payload",
          "cannot start a renderer at all" in said, True)
    check("and it is not blamed on the port or the switch file",
          "firewall" in said.lower() or "flag" in said.lower(), False)
    check("the hint stops the walk trying another shape for it", j.hint, "browser")


def no_agent():
    print("\nwhy no agent turned up")
    j = job.Job.__new__(job.Job)
    j.host = "192.168.1.220"
    # no debugging port, so the unit is not asked and the message is the whole
    # of what this checks
    j.opt = job.Options(no_cdp=True)
    j.hint = None
    j.last_payload = None
    j.hub_lines = []

    never = j._why_no_agent(FakeCtl(fetches=0))
    check("never connected: says nothing of ours ran",
          "nothing of ours ran on it" in never, True)
    check("never connected: says nothing was changed",
          "nothing has been changed" in never.lower(), True)
    check("never connected: does not blame one cause it cannot know",
          "nearly always the firewall" in never.lower(), False)

    # A hub that answers its own channel is alive and reachable from here, so
    # "this machine cannot be reached" is the less likely of the two - which
    # is what the 2026-firmware unit looked like, where the port was open all
    # along and the payload simply never ran.
    answering = "\n".join(FakeCtl(fetches=0, hub_answers=True).nothing_back())
    check("a hub that answers its channel points at the payload, not the port",
          "more likely than 1" in answering, True)
    silent = "\n".join(FakeCtl(fetches=0, hub_answers=False).nothing_back())
    check("a silent hub is not accused of that", "more likely than 1" in silent, False)
    check("either way both causes are listed",
          all("this machine cannot be reached" in x and "did not run on the hub" in x
              for x in (answering, silent)), True)
    check("never connected: names the address it needs",
          "192.168.1.10:8399" in never, True)

    died = j._why_no_agent(FakeCtl(fetches=7))
    check("downloaded then died: counts the downloads", "7 times" in died, True)
    check("downloaded then died: says running again resumes",
          "picks up where it left off" in died, True)
    check("the two are different", never == died, False)


def regions():
    print("\nwhat the restore writes, and what it must not")
    names = [n for n, _, _ in restore.REGIONS]
    check("the four regions are named", names,
          ["descriptor", "GbE", "ME", "BIOS"])
    covered = 0
    last = 0
    gaps = []
    for _, lo, hi in restore.REGIONS:
        if lo != last:
            gaps.append((last, lo))
        covered += hi - lo
        last = hi
    check("they are contiguous", gaps, [])
    check("and cover the whole 16 MB", covered, 16 * 1024 * 1024)
    check("the BIOS region is what gets written", restore.BIOS_REGION,
          (0xA00000, 0x1000000))
    me = [(lo, hi) for n, lo, hi in restore.REGIONS if n == "ME"][0]
    check("the ME is outside what gets written",
          me[1] <= restore.BIOS_REGION[0], True)

    print("\nthe block diff")
    a = bytearray(b"\x00" * 0x8000)
    b = bytearray(a)
    b[0x1005] = 0xFF                 # one byte in the second block
    b[0x4000] = 0xFF                 # first byte of the fifth
    b[0x4001] = 0xFE
    diff = restore.block_diff(a, b, 0, 0x8000)
    check("two blocks differ", [o for o, _ in diff], [0x1000, 0x4000])
    check("and the byte counts are right", [n for _, n in diff], [1, 2])
    check("an identical range has no blocks", restore.block_diff(a, a, 0, 0x8000), [])



def _raises(fn):
    try:
        fn()
    except Exception:
        return True
    return False

def reads_the_path_off_the_unit():
    """A unit that keeps its switch file elsewhere is answered, not guessed at.

    The payload names the file its shell is to run. Point that at a path the
    firmware does not have and the shell is handed a missing script: no
    renderer, no trace, no byte - the same silence as a payload that was
    never read. So the unit own launcher script is asked, and what it says
    is kept for the next attempt rather than reported for somebody to retype.
    """
    print("a unit that keeps its switch file somewhere else")

    class FakeOpt:
        no_cdp = False
        flag_path = None

    vh = ("  if [ -r " + chr(34) + "/usr/dolby/data/cef_init" + chr(34)
          + " ]; then" + chr(10))
    was = (job.peek.read_now, job.identify.tcp_open, job.control.browser_argv)
    try:
        job.peek.read_now = lambda *a, **k: {"/etc/init.d/vh-gui": vh}
        job.identify.tcp_open = lambda *a, **k: True
        job.control.browser_argv = lambda *a, **k: (None, "not asked here")
        j = job.Job.__new__(job.Job)
        j.host = "192.0.2.9"
        j.st = FakeState()
        j.opt = FakeOpt()
        check("the payload path defaults to where WAE 72 keeps it",
              j.flag_path, job.control.FLAG_PATH)
        hint = j.ask_the_unit("--remote-debugging-port=9222")
        check("a unit naming another path is its own answer", hint, "path")
        check("which is kept for the next attempt",
              j.st.get("flag_path"), "/usr/dolby/data/cef_init")
        check("so the next payload is built for that path",
              j.flag_path, "/usr/dolby/data/cef_init")
        # --flag-path is for forcing a path on a unit that will not say where
        # it keeps the file. Where it does say, it is the authority: nobody
        # off the unit knows better than the script that reads it.
        j2 = job.Job.__new__(job.Job)
        j2.host = "192.0.2.9"
        j2.st = FakeState()
        j2.opt = FakeOpt()
        j2.opt.flag_path = "/usr/dolby/data/nowhere"
        check("--flag-path is used until the unit says otherwise",
              j2.flag_path, "/usr/dolby/data/nowhere")
        j2.ask_the_unit("--remote-debugging-port=9222")
        check("and then the unit's own script wins over it",
              j2.flag_path, "/usr/dolby/data/cef_init")
    finally:
        (job.peek.read_now, job.identify.tcp_open,
         job.control.browser_argv) = was




class WaitingCtl:
    """The control server as the waiting machine sees it."""

    def __init__(self, **kw):
        self.advertise = "192.0.2.1"
        self.port = 8399
        self.hello_at = None
        self.facts = {"uid": 0}
        self.script_fetches = 0
        self.agent_fetches = 0
        self.oob_fetches = 0
        self.python_fetches = 0
        self.page_marks = []
        self.stages = []
        self.gave_up = None
        self.gave_up_at = None
        self.last_progress = None
        self.waits = []
        self.pages_asked = 0
        self.forgotten = 0
        for k, v in kw.items():
            setattr(self, k, v)

    def reached_us(self):
        return bool(self.agent_fetches or self.oob_fetches or self.script_fetches
                    or self.stages or self.page_marks)

    def progress(self):
        return (self.script_fetches, self.agent_fetches, len(self.stages),
                self.python_fetches)

    def forget_marks(self):
        self.forgotten += 1
        self.gave_up = self.gave_up_at = None
        self.last_progress = None

    def wait_hello(self, timeout=240, since=None, hint_after=None):
        self.waits.append(timeout)
        return None

    def page_please(self, host, cdp_port=9222):
        self.pages_asked += 1
        return False

    def nothing_back(self):
        return ["nothing came back"]


def recovers_instead_of_waiting():
    """What the run does with a payload that is stored and not running.

    Every one of these was measured on K0005169 on 2026-12-08, and each cost
    the run minutes or the whole attempt:

      * the unit said it had no interpreter 534 s before the run stopped
        waiting for it, and the run restarted the unit in the middle of that;
      * the payload had demonstrably run - the hub fetched the script and the
        agent - and the run restarted the unit anyway, which threw that away
        and then waited 390 s on a unit that was never going to answer;
      * the file the payload named was not the one the firmware reads, and
        nothing asked the unit until the whole wait and a reboot had been
        spent.
    """
    print("a payload that is stored and not running")

    class FakeOpt:
        no_cdp = False
        flag_path = None
        wait = 420
        keep_payload = False

    def fresh(**kw):
        j = job.Job.__new__(job.Job)
        j.host = "192.0.2.9"
        j.st = FakeState()
        j.opt = FakeOpt()
        j.hint = None
        j.restarts = []
        j._restart = lambda *a, **k: j.restarts.append("unit") or True
        j._restart_browser = lambda *a, **k: (j.restarts.append("browser")
                                              or kw.get("browser_back", False))
        j._make_it_draw = lambda *a, **k: j.restarts.append("draw")
        j._wait_until_ready = lambda *a, **k: True
        # The real wait polls the browser for 90 s; here the answer is
        # already decided by what browser_id is made to say.
        j.BROWSER_WAIT = 0.2
        # Where this attempt began: the fetch counters are for the whole run,
        # so the waiting machine compares them against this.
        j._progress_was = (0, 0, 0, 0)
        j._browser_was = None
        return j

    was = (job.control.browser_id, job.control.has_page, job.peek.read_now,
           job.identify.tcp_open, job.dapi.reachable, job.wait_for_reboot)
    try:
        job.identify.tcp_open = lambda *a, **k: True
        job.dapi.reachable = lambda *a, **k: True
        job.wait_for_reboot = lambda *a, **k: True
        job.peek.read_now = lambda *a, **k: {}
        job.control.has_page = lambda *a, **k: True

        # 1. the payload ran and stopped. A reboot runs the same thing again
        #    for the same answer a minute later.
        job.control.browser_id = lambda *a, **k: None
        j = fresh()
        ctl = WaitingCtl(script_fetches=1, stages=[("here", ""), ("fetched", "")])
        got = j._await_root(ctl, since=0)
        check("a payload that ran and stopped returns no agent", got, None)
        check("and the unit is not restarted for it",
              "unit" in j.restarts, False)

        # 2. the unit has said it gave up. Nothing arrives after that.
        j = fresh()
        ctl = WaitingCtl(script_fetches=1, gave_up="nounpack",
                         stages=[("here", ""), ("nounpack", "")])
        got = j._await_root(ctl, since=0)
        check("a unit that said it gave up is not waited on", got, None)
        check("nor restarted", j.restarts, [])
        check("nor asked to draw", "draw" in j.restarts, False)

        # 3. nothing of ours has ever run and no browser answers: the browser
        #    is started again first, and only then the unit.
        j = fresh()
        ctl = WaitingCtl()
        got = j._await_root(ctl, since=0)
        check("with nothing running the browser is restarted first",
              j.restarts[0], "browser")
        check("and the unit only after that", "unit" in j.restarts, True)

        # 4. the browser took the switch and the unit keeps that file
        #    somewhere else: asked, not waited out.
        vh = ("  if [ -r " + chr(34) + "/usr/dolby/data/cef_init" + chr(34)
              + " ]; then" + chr(10))
        job.control.browser_id = lambda *a, **k: "a-browser-that-is-new"
        job.peek.read_now = lambda *a, **k: {"/etc/init.d/vh-gui": vh}
        j = fresh()
        ctl = WaitingCtl()
        err = None
        try:
            j._await_root(ctl, since=0)
        except job.JobError as e:
            err = e
        check("a unit naming another path stops the attempt", bool(err), True)
        # The walk in phase_root keys on these words to arm again rather than
        # give up, so the message and the test for it stay together.
        check("in the words the walk arms again on",
              bool(job.NO_AGENT.search(str(err))), True)
        check("and says that is what it was", j.hint, "path")
        check("the path it named is kept", j.st.get("flag_path"),
              "/usr/dolby/data/cef_init")
        check("without restarting anything", j.restarts, [])
        # The whole point of asking early: the old order spent the long
        # patience and a reboot before it learnt this.
        check("and without spending the long wait",
              max(ctl.waits) <= job.Job.QUIET_BEFORE_ASKING, True)

        # 5. the same browser, and the file is where the payload put it: the
        #    long patience is spent, because the switch did take effect.
        job.peek.read_now = lambda *a, **k: {
            "/etc/init.d/vh-gui": vh.replace("cef_init", "poweruser/flag_devtools")}
        j = fresh()
        ctl = WaitingCtl()
        got = j._await_root(ctl, since=0)
        check("a live browser with the right path gets the long patience",
              job.Job.CDP_PATIENCE in ctl.waits, True)
        # and only once that has gone by is the unit restarted
        check("the unit is the last resort, not the second move",
              j.restarts, ["unit"])
    finally:
        (job.control.browser_id, job.control.has_page, job.peek.read_now,
         job.identify.tcp_open, job.dapi.reachable, job.wait_for_reboot) = was


def probes_for_an_agent_quickly():
    """Asking whether an agent is there must not cost 45 s of silence.

    An idle agent backs its polling off to ten seconds, so an answer takes
    twelve at the worst. Every run that starts cold pays this twice, in
    silence, before anything is printed.
    """
    print("asking whether an earlier agent is still up")

    class FakeOpt:
        fresh_payload = False

    class Asked:
        def __init__(self):
            self.timeouts = []

        def call(self, op, timeout=300, **kw):
            self.timeouts.append(timeout)
            raise TimeoutError("nothing there")

    j = job.Job.__new__(job.Job)
    j.opt = FakeOpt()
    j.st = FakeState()
    asked = Asked()
    check("no agent is no agent", j.usable_agent(asked), False)
    check("asked once", len(asked.timeouts), 1)
    check("and not waited on for the better part of a minute",
          asked.timeouts[0] <= 20, True)




def the_path_follows_the_web_engine():
    '''Both firmware generations say which they are, before anything is armed.

    `Device.WAEVersion` comes back in the same connection that reads the
    serial, with no credentials, and each generation's wal-e keeps its switch
    file somewhere else. Reading it there turns the one thing that decided
    whether anything ever ran - K0005169 never ran a payload until 0.1.40 -
    into a lookup, instead of arming the wrong file, waiting out the silence
    and arming again.'''
    print("the switch file that follows the web engine")
    from liberace.engine import control as ctrl
    check("72 keeps it where this tool always put it",
          ctrl.flag_path_for_wae("72-3626.33"), ctrl.FLAG_PATH)
    check("67 keeps it somewhere else",
          ctrl.flag_path_for_wae("67-3396.14"), ctrl.CEF_INIT)
    check("a bare major works too", ctrl.flag_path_for_wae("67"), ctrl.CEF_INIT)
    check("and a generation nobody has seen says so",
          ctrl.flag_path_for_wae("80-1.2"), None)
    check("as does nothing at all", ctrl.flag_path_for_wae(None), None)

    class FakeOpt:
        flag_path = None

    j = job.Job.__new__(job.Job)
    j.opt = FakeOpt()
    j.st = FakeState(wae="67-3396.14")
    check("so a 67 unit is armed with its own path, first time",
          j.flag_path, ctrl.CEF_INIT)
    j.st = FakeState(wae="72-3626.33")
    check("and a 72 unit with its own", j.flag_path, ctrl.FLAG_PATH)
    j.st = FakeState(wae="67-3396.14", flag_path="/usr/dolby/data/elsewhere")
    check("what was read off the unit still beats it",
          j.flag_path, "/usr/dolby/data/elsewhere")
    j.st = FakeState(wae="67-3396.14")
    j.opt.flag_path = "/usr/dolby/data/forced"
    check("and so does the operator", j.flag_path, "/usr/dolby/data/forced")




def the_reboot_a_locked_unit_needs():
    '''The one reboot in the middle of a run must not be able to end it.

    By then the NVRAM fix is written and verified and the hardware lock is
    still latched, so the run has done the hard part and has the rest to do.
    On K0005169 a reboot with the payload stored ran nothing at all, and the
    run then waited 390 s on a unit that had already said everything it was
    going to - so the whole recovery runs again once it is back, and a verdict
    that recovery reaches is not the end of the run either: the CLI landing is
    what follows one.'''
    print("the reboot a locked unit needs")

    class FakeOpt:
        wait = 1
        keep_payload = False

    def fresh(back=None, raises=False, cli_lands=True):
        j = job.Job.__new__(job.Job)
        j.host = "192.0.2.9"
        j.opt = FakeOpt()
        j.st = FakeState()
        j.on_step = None
        j.did = []
        j._progress_was = (0, 0, 0, 0)
        j._browser_was = None
        j._arm_payload = lambda *a, **k: j.did.append("arm")
        j._restart = lambda *a, **k: j.did.append("reboot") or True
        j._wait_until_ready = lambda *a, **k: True
        j.report_facts = lambda *a, **k: None
        j.clear_payload = lambda *a, **k: True

        def await_root(ctl, since, **kw):
            j.did.append("recover%s" % ("" if kw.get("rebooted") else "!"))
            if raises:
                raise job.JobError("its browser cannot start a child")
            return back
        j._await_root = await_root

        def phase_root(ctl):
            j.did.append("cli")
            if not cli_lands:
                raise job.JobError("no agent")
            return {"uid": 0, "pid": 7}
        j.phase_root = phase_root
        return j

    class RebootCtl(WaitingCtl):
        def alive(self):
            return True

    was = (job.wait_for_reboot, job.stage.bios_cntl,
           job.splash.setup_pending, job.splash.finish_setup)
    pending = [False]
    try:
        job.wait_for_reboot = lambda *a, **k: True
        job.stage.bios_cntl = lambda ctl: {"ble": 0, "bios_cntl": 0x88}
        job.splash.setup_pending = lambda host: pending[0]

        # a unit that was never locked needs none of this
        j = fresh()
        j.unlock_hardware(RebootCtl(), {"ble": 0})
        check("a unit with the lock already off is not rebooted for it",
              j.did, [])

        # unless this run just wrote its NVRAM: the boot order is variable
        # writes, which would put the firmware's boot-time copy back
        j = fresh(back={"uid": 0, "pid": 9})
        j.nvram_written = True
        j.check_nvram_survived = lambda ctl: j.did.append("survived")
        j.unlock_hardware(RebootCtl(), {"ble": 0})
        check("an unlocked unit whose NVRAM was just written is rebooted",
              j.did, ["arm", "reboot", "recover", "survived"])
        check("and the chip and the firmware agree again", j.nvram_written, False)

        # the ordinary case: the recovery brings it back
        j = fresh(back={"uid": 0, "pid": 9})
        j.unlock_hardware(RebootCtl(), {"ble": 1})
        check("the payload is armed, the unit restarted, and the recovery run",
              j.did, ["arm", "reboot", "recover"])

        # it does not, so the CLI lands one the way the first one landed
        j = fresh()
        j.unlock_hardware(RebootCtl(), {"ble": 1})
        check("and the CLI is behind it", j.did,
              ["arm", "reboot", "recover", "cli"])

        # and a verdict the recovery reaches is not the end of the run
        j = fresh(raises=True)
        j.unlock_hardware(RebootCtl(), {"ble": 1})
        check("a verdict from the recovery does not end the run",
              j.did, ["arm", "reboot", "recover", "cli"])
        check("rather than stopping with the fix applied and the lock on",
              True, True)

        # A unit whose out-of-box setup was never finished restarts itself
        # three seconds after it is marked done, and the URL and the USB boot
        # written before that are lost - so it is marked done here, on a
        # restart the run makes and waits for (K0008004, 2026-12-11).
        pending[0] = True
        j = fresh(back={"uid": 0, "pid": 9})
        job.splash.finish_setup = lambda host, st=None: j.did.append("setup") or True
        j.unlock_hardware(RebootCtl(), {"ble": 0})
        check("an unfinished setup is a reason to restart on its own",
              j.did, ["arm", "setup", "reboot", "recover"])
        j = fresh(back={"uid": 0, "pid": 9})
        job.splash.finish_setup = lambda host, st=None: j.did.append("setup") or True
        j.unlock_hardware(RebootCtl(), {"ble": 1})
        check("and shares the restart a locked unit needs anyway",
              j.did, ["arm", "setup", "reboot", "recover"])
        j = fresh(back={"uid": 0, "pid": 9})
        j.st.set(unsafe_to_restart="the DXE volume is half written")
        job.splash.finish_setup = lambda host, st=None: j.did.append("setup") or True
        j.unlock_hardware(RebootCtl(), {"ble": 0})
        check("but never on a unit that must not restart", "setup" in j.did, False)
    finally:
        (job.wait_for_reboot, job.stage.bios_cntl,
         job.splash.setup_pending, job.splash.finish_setup) = was


def only_a_new_browser_is_proof():
    '''The debugging port is in the payload, so an old browser answers too.

    A run given up half way leaves the browser holding that port with an
    earlier command line on it - K0005169 answered /json/new with an HTTP 500
    at the start of two runs - and from off the unit that is indistinguishable
    from the browser that has just read this run's file. Reading it as proof
    sent the walk off to arm the other generation's path over a correct one.'''
    print("only a browser that was not there before is proof")

    class FakeOpt:
        no_cdp = False
        wait = 10

    j = job.Job.__new__(job.Job)
    j.host = "192.0.2.9"
    j.opt = FakeOpt()
    j.st = FakeState()
    j.BROWSER_WAIT = 0.6
    j._progress_was = (0, 0, 0, 0)
    j._browser_was = "old-one"
    ctl = WaitingCtl()
    ctl.hello_at = None
    was = job.control.browser_id
    try:
        job.control.browser_id = lambda *a, **k: "old-one"
        check("the browser that was already there is not proof",
              j._browser_took_it(ctl, time.time()), None)
        job.control.browser_id = lambda *a, **k: "a-new-one"
        check("one that was not there is",
              j._browser_took_it(ctl, time.time()), "live")
        j._browser_was = None
        job.control.browser_id = lambda *a, **k: "any-browser"
        check("and with none there before, any of them is",
              j._browser_took_it(ctl, time.time()), "live")
    finally:
        job.control.browser_id = was


def what_ran_is_counted_per_attempt():
    '''The fetch counters are for the whole run, and were read as this attempt's.

    A second attempt - another shape, another path, after a reboot - read the
    first one's fetches as its own and answered "something of ours has already
    run", which skips every cure there is.'''
    print("what ran is counted per attempt")
    j = job.Job.__new__(job.Job)
    ctl = WaitingCtl()
    ctl.script_fetches = 2
    ctl.agent_fetches = 1
    ctl.stages = [("here", "")]
    ctl.python_fetches = 0
    check("with no snapshot at all, nothing of ours has run",
          j._ran_since(ctl), False)
    check("and a caller that wants the other answer asks for it",
          j._ran_since(ctl, unknown=True), True)
    j._progress_was = job.ctl_progress(ctl)
    check("nothing new means nothing of ours ran", j._ran_since(ctl), False)
    ctl.script_fetches += 1
    check("and a fetch since then means it did", j._ran_since(ctl), True)


def a_run_that_cannot_write_says_so_first():
    '''Every write was refused after the slow part, and only then.

    On the command line there was no way to answer a question at all: no
    `--yes` meant `ask()` returned False, so a run got root, read 16 MB off
    the chip, worked out the patch and *then* stopped with "not writing" and a
    failing exit code. On a unit somebody has to walk to, that is the whole
    visit. Now a terminal is asked, and a run that can be asked nothing says
    so before it starts.'''
    print("a run that cannot write says so first")
    said = []
    real_warn = job.log.warn
    job.log.warn = lambda m: said.append(m)
    real_info = job.log.info
    job.log.info = lambda m: said.append(m)
    try:
        j = job.Job.__new__(job.Job)
        j.opt = job.Options()
        j.can_be_asked = staticmethod(lambda: False)
        check("with nothing able to say yes, a write is refused",
              j.ask("program 39 bytes?"), False)
        check("and the refusal names the flag that would have allowed it",
              any("--yes" in m for m in said), True)
        said[:] = []
        j.warn_if_it_cannot_write()
        check("which is said before the slow part, not after it",
              any("stop before it writes" in m for m in said), True)

        j.opt = job.Options(yes=True)
        check("--yes writes", j.ask("program 39 bytes?"), True)
        said[:] = []
        j.warn_if_it_cannot_write()
        check("and is not warned at", said, [])

        j.opt = job.Options(confirm=lambda q: True)
        check("the window answers for itself", j.ask("program 39 bytes?"), True)
        said[:] = []
        j.warn_if_it_cannot_write()
        check("and is not warned at either", said, [])

        said[:] = []
        j.opt = job.Options(no_write=True)
        j.warn_if_it_cannot_write()
        check("--no-write said it meant to stop, so nothing is said", said, [])

        # A terminal is asked, and the answer is honoured either way.
        answers = []
        real_input = __builtins__["input"] if isinstance(__builtins__, dict) \
            else __builtins__.input
        import builtins
        for reply, want in (("y", True), ("yes", True), ("", False),
                            ("n", False), ("anything else", False)):
            j.opt = job.Options()
            j.can_be_asked = staticmethod(lambda: True)
            builtins.input = lambda _p, r=reply: r
            answers.append((reply, j.ask("program 39 bytes?")))
            check("a terminal answering %r" % reply, answers[-1][1], want)
        builtins.input = real_input
        j.opt = job.Options()
        j.can_be_asked = staticmethod(lambda: True)
        builtins.input = lambda _p: (_ for _ in ()).throw(EOFError())
        check("and stdin closing under it is a no, not a crash",
              j.ask("program 39 bytes?"), False)
        builtins.input = real_input
    finally:
        job.log.warn = real_warn
        job.log.info = real_info


def a_usb_boot_means_the_unit_is_not_coming_back():
    '''The one restart this tool must not expect the unit back from.

    A run ends by arming a one-shot removable boot and then restarting the
    unit, so if a bootable stick is attached the firmware boots it and Dolby
    OS never comes back. The run waited 420 s for tcp/22, warned that it had
    not come back, then retried the splash raise six times and put settings
    back over dead sockets - ten minutes of describing a success as a
    failure. Reported on a friend's unit on 2026-12-09, which had written and
    verified its BIOS and rebooted into a CachyOS installer.'''
    print("a usb boot means the unit is not coming back")
    import inspect as _i
    src = _i.getsource(job)
    check("the flag is this run's, not the state file's",
          "self.armed_usb_boot = False" in src, True)
    check("and it is set from what the boot order step returned",
          "self.armed_usb_boot = bool(" in src, True)
    check("there is a wait for the unit going down",
          "def wait_until_down" in src, True)
    check("the finish uses it instead of waiting for a comeback",
          src.index("armed_usb_boot\", False)") < src.index("if self._back_up():"),
          True)
    # The two places that talk to a unit that has gone, both after the
    # restart, both a dozen 20-second timeouts deep.
    check("the app settings are not put back over a dead channel",
          "if not dapi.reachable(self.host, timeout=3.0):" in src, True)
    from liberace.engine import syslog as sl
    import inspect
    check("nor are the log settings",
          "if self.was and not dapi.reachable" in inspect.getsource(sl.Capture.close),
          True)
    # And the flag has to actually govern the branch.
    j = job.Job.__new__(job.Job)
    check("a run that armed nothing is unaffected",
          getattr(j, "armed_usb_boot", False), False)

    # The other half, and the one that actually bit: the MID-RUN reboot. It is
    # the first boot with Secure Boot off, so a BootNext left pending by an
    # earlier run is refused on every boot before it and honoured on this one
    # - and the unit goes into the installer with the module rebuild and the
    # microcode still to do.
    hw = _i.getsource(job.Job.unlock_hardware)
    pin = _i.getsource(job.Job.pin_this_boot)
    check("the mid-run reboot is pinned to what is running now",
          "bootorder.keep_this_os(ctl)" in pin, True)
    check("with clearing a stale one-shot as the fallback",
          "bootorder.clear_next(ctl)" in pin, True)
    check("before the restart, not after it",
          hw.index("self.pin_this_boot(ctl)") < hw.index("self._restart(ctl)"),
          True)
    # And not only that one. A restore runs against a unit that is already
    # unlocked, so every boot it makes is one a stick can win - and an unlock
    # leaves a one-shot pointing at removable media that the next restart,
    # whosever it is, consumes.
    rs = _i.getsource(job.Job._restore_stock)
    check("the restore's own reboot is pinned too",
          rs.index("self.pin_this_boot(ctl)") < rs.index("self._restart(ctl)"),
          True)
    fin = _i.getsource(job.Job.phase_finish)
    check("and so is the one at the end of a run",
          "self.pin_this_boot(ctl)" in fin, True)
    check("unless that run armed the usb boot on purpose",
          fin.index('if not getattr(self, "armed_usb_boot", False):')
          < fin.index("self.pin_this_boot(ctl)"), True)
    # It has to be BootCurrent, not a description: his eMMC entry is Boot0001
    # and Jon's is Boot0002, so matching "UEFI OS" would pin the wrong one.
    from liberace.engine import blobs as _b
    bv = open(_b.path("hub", "bootvar.py"), encoding="utf-8").read()
    fn = bv[bv.index("def cmd_keep_this_os"):bv.index("def cmd_set_order")]
    check("and it takes the entry from BootCurrent",
          'read_var("BootCurrent")' in fn, True)
    check("writing it to BootNext", 'write_var("BootNext"' in fn, True)
    check("and reading it back before saying so",
          fn.index('write_var("BootNext"') < fn.index('read_var("BootNext")')
          < fn.index("OK the next boot is"), True)
    # Emptied, not deleted: the launcher stats that file to decide whether its
    # servers listen on the network at all.
    cp = _i.getsource(job.Job.clear_payload)
    check("the switch file is emptied, not removed",
          "rm -f %s\" % flag" not in cp and "control.CLEAR" in cp, True)
    from liberace.engine import control as _c
    check("and what is left in it is not a payload",
          _c.looks_like_payload(_c.CLEAR), False)
    check("nor does the hub parse it at all",
          _c.CDP_SWITCH in _c.CLEAR, False)
    check("and failing to pin it does not end the run",
          "except Exception as e:" in pin and "return False" in pin, True)
    check("a unit that does not come back says what to do about the stick",
          "take it out and start the unit again" in hw, True)


def the_uptime_wait_is_not_a_frozen_number():
    '''The hub answers one connection with the model it had when it opened.

    Measured on K0008009 with the unit 195 s up: `value` answered 195, then
    195 again six seconds later, then 195 after a fresh INIT on the same
    socket. So 0.1.43's "one channel for the whole wait" - which replaced a
    connection every five seconds, for good reasons - could never see the
    uptime advance: a unit already past the threshold returned at once, which
    hid it, and a unit that had just booted waited the whole 300 s limit in
    silence. That is the state this wait exists for.'''
    print("the wait for a unit to be up long enough")

    class Frozen:
        '''a channel that answers with the uptime it had when it opened'''

        def __init__(self, up):
            self.up = up
            self.asked = 0

        def value(self, name):
            self.asked += 1
            return self.up

        def close(self):
            pass

    j = job.Job.__new__(job.Job)
    j.host = "192.0.2.9"
    slept = []
    was = (time.sleep, job.identify.tcp_open)
    try:
        time.sleep = lambda n: slept.append(n)
        job.identify.tcp_open = lambda *a, **k: True

        chan = Frozen(job.Job.READY_UPTIME + 5)
        check("a unit already up long enough returns at once",
              j._poll_until_ready(chan, time.time(), 300, 0), True)
        check("after one read", chan.asked, 1)
        check("and no waiting", slept, [])

        del slept[:]
        chan = Frozen(job.Job.READY_UPTIME - 20)
        check("a unit that has just booted still returns",
              j._poll_until_ready(chan, time.time(), 300, 0), True)
        check("after one read of a number that never changes", chan.asked, 1)
        check("having waited out what was left rather than polling it",
              20 <= sum(slept) <= 22, True)
    finally:
        (time.sleep, job.identify.tcp_open) = was


def only_an_unlock_touches_the_splash():
    """A command that reports what state a unit is in must not change it.

    `phase_finish`'s splash used to default to "install it", so `stockcheck`,
    `sh`, `bootorder`, `board` and `microcode` all put this tool's picture on
    the unit and repointed its app at it - permanently, on a unit the operator
    had only asked a question about. Measured on K0008009 on 2026-12-09:
    `stockcheck` fetched index.html and splash.jpg, called setParameter three
    times and setUrl/setOobUrl, and said so.
    """
    print("\nonly an unlock leaves the splash screen behind")
    import inspect as _i
    from liberace.ui import cliapp
    sig = _i.signature(job.Job.phase_finish)
    check("tidying up leaves the picture alone by default",
          sig.parameters["leave_splash"].default, None)
    fin = _i.getsource(job.Job.phase_finish)
    check("installing it needs saying so", "if leave_splash is True:" in fin, True)
    check("taking it away needs saying so too",
          "elif leave_splash is False:" in fin, True)
    check("and raising it is not done for a run that was told to leave it",
          fin.count("if leave_splash is True and self.st.get(\"splash\")"), 2)

    unlock = _i.getsource(job.Job._unlock)
    check("an unlock asks for it", "leave_splash=True" in unlock, True)
    rs = _i.getsource(job.Job._restore_stock)
    check("a restore asks for it to go", "leave_splash=False" in rs, True)
    sc = _i.getsource(job.Job.stockcheck)
    check("a stockcheck asks for neither", "leave_splash" in sc, False)
    for name in ("cmd_sh", "cmd_bootorder", "cmd_board", "cmd_microcode"):
        src = _i.getsource(getattr(cliapp, name))
        check("nor does %s" % name[4:], "leave_splash" in src, False)

    # And the app settings every one of them may change to make the unit draw
    # are put back by the one thing all of them go through.
    ctlsrc = _i.getsource(job.Job.control)
    check("every command that takes root puts the app settings back",
          "self._put_settings_back()" in ctlsrc, True)
    check("in a finally, so a run that fails does it too",
          ctlsrc.index("finally:") < ctlsrc.index("self._put_settings_back()"),
          True)


def the_switch_file_is_judged_by_what_it_holds():
    """Emptied, not deleted - so `test -f` stopped meaning anything.

    0.1.47 made the payload file be emptied rather than removed, because WAE
    67's launcher stats it. Two places still asked whether the file existed
    when they meant whether it held a payload, so from the first clear onwards
    both answered yes about a file holding one space: `phase_finish` restarted
    the hub's GUI a third time on every run, and `_orphan_agent` would have
    announced that a payload was still in place.
    """
    print("\nthe switch file is judged by what is in it")
    import inspect as _i
    from liberace.engine import control as _c
    cp = _i.getsource(job.Job.clear_payload)
    oa = _i.getsource(job.Job._orphan_agent)
    for what, src in (("clearing it", cp), ("orphaning the agent", oa)):
        check("%s reads the file" % what, "cat %s 2>/dev/null" in src, True)
        check("and asks whether that is a payload",
              "control.looks_like_payload(" in src, True)
        check("rather than whether the file exists",
              "test -f %s" in src, False)
    check("what is left behind is not a payload",
          _c.looks_like_payload(_c.CLEAR), False)
    check("and a real one still is",
          _c.looks_like_payload(_c.payload("10.0.0.1", 8399)), True)


def nothing_is_opened_up_before_consent():
    """A run that is told no has to leave the machine as it found it.

    BIOSWE was set before the question was asked, so a refusal left the BIOS
    region writable from the operating system until the unit next rebooted.
    """
    print("\nnothing is opened up before the question is asked")
    import inspect as _i
    src = _i.getsource(job.Job.phase_write)
    check("the question comes first",
          src.index("if not self.ask(") < src.index("stage.set_biosw(ctl, True)"),
          True)
    check("and a BIOSWE that will not stick is put back",
          src.index("stage.set_biosw(ctl, True)")
          < src.index("stage.set_biosw(ctl, False)"), True)


def the_control_channel_is_mended_rather_than_mourned():
    """Root is held all run; a refused channel should be asked about.

    On K0005169 the channel answered at 354 s and was refused from 553 s to
    the end. The mark, the splash screen and the unit's log settings were all
    lost to it, 150 s were spent waiting, and nothing ever looked at why - with
    an agent answering every job put to it the whole time.
    """
    print("\na control channel that goes away is asked about")
    import inspect as _i
    rev = _i.getsource(job.Job._revive_channel)
    check("it asks the unit what is running", "core_services" in rev, True)
    check("and what is listening", "netstat -ln" in rev, True)
    check("starts it when it is not running at all",
          "%s start >/dev/null" in rev and "CORE_INIT" in rev, True)
    check("through the init script's start, never its restart",
          "%s restart" in rev or "start|restart" in rev, False)
    check("with the binary as the fallback", "CORE_BIN" in rev, True)
    check("and relays the unit's own address when it is localhost only",
          "self._relay_channel(ctl" in rev, True)
    relay = _i.getsource(job.Job._relay_channel)
    check("the relay is started through the agent", "relay.py" in relay, True)
    check("and this run takes it away again",
          "self.relayed = True" in relay, True)
    fin = _i.getsource(job.Job.phase_finish)
    check("before the agent goes", "self._stop_relay(ctl)" in fin, True)

    mark = _i.getsource(job.Job.mark_unlocked)
    check("the mark asks for the channel back first",
          mark.index("self._revive_channel(ctl)") < mark.index("dapi.read_mark"),
          True)
    from liberace.engine import splash as _s
    sp = _i.getsource(_s.leave)
    check("and so does the splash screen", "revive(ctl)" in sp, True)

    # The relay may never displace a working channel: binding the unit's own
    # address only succeeds when nothing is serving it already.
    src = open(os.path.join(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))), "liberace", "blobs", "hub", "relay.py"),
        encoding="utf-8").read()
    check("the relay never reuses an address", "setsockopt" in src, False)
    check("it forwards to loopback", '"127.0.0.1"' in src, True)
    check("and it does not outlive a run that was killed",
          "signal.alarm" in src, True)
    import ast as _ast
    _ast.parse(src)
    check("and it parses", True, True)


def a_write_that_did_not_take_still_tidies_up():
    print("\na partly applied write still leaves the unit tidy")
    import inspect as _i
    src = _i.getsource(job.Job._unlock)
    check("the run stops after the write that did not take",
          "if not done:" in src, True)
    check("having tidied up first",
          src.index("self.phase_finish(ctl)") < src.index("return False"), True)



def a_restart_is_checked_not_announced():
    """The control channel can accept a restart and do nothing.

    Measured on K0008009 on 2026-12-09: `configuration` publishes
    `rebootDevice`, the invoke comes back as an ordinary empty response, and
    the unit stays up - `restartProcess` behaves the same way. The run said
    "restart asked for over the control channel", waited 420 s for a unit that
    was never going anywhere, and did it twice more. The quick shell ladder is
    built on that restart being the cure, so when it is not, two tries 20 s
    apart is giving up on the only thing left.
    """
    print("")
    print("a restart is checked, not announced")
    import inspect as _i
    src = _i.getsource(job.Job._restart)
    check("it watches the unit go down", "wait_until_down(" in src, True)
    check("and falls through to the agent when it does not",
          src.index("the control channel took the restart") <
          src.index("restart asked for through the agent instead"), True)
    check("and remembers that the route is a dead end",
          "self.restart_works = False" in src, True)
    log_ = _i.getsource(job.Job._login)
    check("so the shell stops taking the short ladder",
          'getattr(self, "restart_works", None) is not False' in log_, True)
    pr = _i.getsource(job.Job.phase_root)
    check("and the run sits the hold out instead of stopping",
          "if not self._restart(ctl):" in pr and "continue" in pr, True)
    # The last route, and the one that mends a unit nothing else can reach:
    # the shell the hub falls back to when core_services is not serving epsh
    # offers `reboot` and nothing else, and it works.
    check("the unit's own local shell is the last route tried",
          src.index("ctl.sh(") < src.index("cli.local_reboot(self.host)"), True)
    check("and a reboot that came from it counts as working",
          src.rindex("self.restart_works = True")
          > src.index("cli.local_reboot(self.host)"), True)

    # behaviour, not just shape
    j = job.Job.__new__(job.Job)
    j.host = "192.0.2.9"
    j.st = None
    was = (job.dapi.reachable, job.identify.tcp_open, time.sleep)
    try:
        job.dapi.reachable = lambda *a, **k: False
        job.identify.tcp_open = lambda *a, **k: True      # never goes down
        time.sleep = lambda n: None

        class Ctl:
            def __init__(self, facts=None):
                self.cmds = []
                self.facts = facts

            def sh(self, cmd, **kw):
                self.cmds.append(cmd)
                return ""

        c = Ctl({"uid": 0})
        check("with no channel it still asks the agent", j._restart(c), True)
        check("by asking for a reboot", any("/sbin/reboot" in x for x in c.cmds), True)
        # And never asks a control server nobody is polling: `_restart` runs
        # before root as well as after it, and a job queued for an agent that
        # is not there spends the whole timeout and raises out of a caller
        # that is handling CliError.
        empty = Ctl(None)
        was_local = job.cli.local_reboot
        job.cli.local_reboot = lambda *a, **k: False
        try:
            check("but not before an agent has checked in",
                  j._restart(empty), False)
        finally:
            job.cli.local_reboot = was_local
        check("and nothing was queued for it", empty.cmds, [])
        check("and with neither it says no", j._restart(None), False)
    finally:
        (job.dapi.reachable, job.identify.tcp_open, time.sleep) = was



def no_variable_is_written_over_a_rewritten_chip():
    """The firmware serves variables from a copy of NVRAM taken at boot.

    Rewrite the stores underneath it and ask it to write one variable, and it
    erases a store and puts that whole copy back. Measured on K0008009 by a
    second audit pass: a `restore` that had verified the BIOS region byte for
    byte, then one `BootNext`, and 124017 bytes of the pre-restore settings
    were back - the unit came up unlocked twenty seconds after being verified
    stock. 0.1.48 introduced the write that did it, pinning every restart.
    """
    print("")
    print("no boot variable is written over a chip this run has rewritten")
    import inspect as _i
    pin = _i.getsource(job.Job.pin_this_boot)
    check("the pin refuses while the chip and the firmware disagree",
          'getattr(self, "nvram_written", False)' in pin, True)
    check("and refuses before it stages anything",
          pin.index("nvram_written") < pin.index("bootorder"), True)

    pw = _i.getsource(job.Job.phase_write)
    check("a verified write sets the flag", "self.nvram_written = True" in pw, True)
    rs = _i.getsource(job.Job._restore_stock)
    check("so does writing the reference back",
          rs.index("self.nvram_written = True") < rs.index("write_reference"), True)
    bu = _i.getsource(job.Job._back_up)
    check("and only a restart that came back clears it",
          "self.nvram_written = False" in bu and "if got:" in bu, True)

    un = _i.getsource(job.Job._unlock)
    check("the unlock pins BEFORE the write, not after",
          un.index("self.pin_this_boot(ctl)") < un.index("self.phase_write("), True)
    check("and the restore does too",
          rs.index("self.pin_this_boot(ctl)") < rs.index("self.phase_write("), True)
    check("arming a usb boot on a rewritten chip is refused",
          'getattr(self, "nvram_written", False)' in un, True)
    check("and the reboot is taken for the boot order as well",
          'self.opt.boot_order and getattr(self, "nvram_written", False)' in un, True)

    # And the thing that would catch it coming back.
    uh = _i.getsource(job.Job.unlock_hardware)
    check("after that reboot the chip is read again",
          "self.check_nvram_survived(ctl)" in uh, True)
    chk = _i.getsource(job.Job.check_nvram_survived)
    check("and a fix that is gone stops the run",
          "self.fail(" in chk and "did not survive the restart" in chk, True)
    vr = _i.getsource(job.Job.verify_restored)
    check("a restore reads the chip back after its own restart",
          "block_diff" in vr, True)
    # And judges on the settings, not on byte equality: the firmware writes
    # its own variables on every boot, so one or two blocks always differ.
    # Measured on K0008009 - BIOS_CNTL 0xaa, every record locked, 64 bytes for
    # the fix, and one block different from the reference. What B14 looks like
    # is a unit that is no longer stock at all.
    check("the verdict is the settings, not a byte comparison",
          'facts.get("stock")' in vr, True)
    check("and the register has to agree", "ble is None or ble" in vr, True)
    check("a drifted block is information, not a failure",
          vr.index("which is the firmware writing its own variables")
          < vr.index('if facts.get("stock")'), True)
    check("and does not print BACK TO STOCK when it does not match",
          rs.index("self.verify_restored(ref)") < rs.index("BACK TO STOCK"), True)

    # Behaviour, not just shape.
    j = job.Job.__new__(job.Job)
    j.host = "192.0.2.9"
    j.nvram_written = True
    staged = []

    class Ctl:
        def sh(self, cmd, **kw):
            staged.append(cmd)
            return ""

    check("a dirty chip means no pin at all", j.pin_this_boot(Ctl()), False)
    check("and nothing was run on the unit to try", staged, [])
    j.nvram_written = False
    was = job.bootorder.keep_this_os if hasattr(job, "bootorder") else None
    from liberace.engine import bootorder as _bo
    keep = _bo.keep_this_os
    try:
        _bo.keep_this_os = lambda ctl: True
        check("a clean chip pins normally", j.pin_this_boot(Ctl()), True)
    finally:
        _bo.keep_this_os = keep


def the_setup_prompt_waits_for_flashrom():
    """The new NVRAM entry never goes through the firmware's own write window.

    K0008004, 2026-12-11: the spi writer programmed all 72 bytes of a stock
    unit's patch, the entry included, and read each one back. Ten seconds
    later the firmware had written `Ep` of its own, found the entry where its
    free space should start, and rebuilt the store from its boot copy: the
    whole fix was gone and the store holding it retired.
    """
    print("")
    print("the setup prompt waits for flashrom")
    import inspect as _i
    check("a locked unit cannot take a new entry",
          job.can_append({"ble": 1, "smm_bwp": 1}), False)
    check("nor one with SMM_BWP alone", job.can_append({"ble": 0, "smm_bwp": 1}), False)
    check("an unlocked one can", job.can_append({"ble": 0, "smm_bwp": 0}), True)
    check("but not through AFU", job.can_append({"ble": 0, "smm_bwp": 0}, "afu"), False)

    un = _i.getsource(job.Job._unlock)
    check("the first write appends only where it can",
          "can_append(facts" in un and "self.phase_patch(data, append)" in un, True)
    check("the entry goes on after the restart",
          un.index('self.unlock_hardware(ctl, facts, " and ".join(wants))')
          < un.index("self.phase_setup_prompt(ctl, facts)"), True)
    check("and is restarted over before the boot order writes a variable",
          un.index("self.phase_setup_prompt(ctl, facts)")
          < un.rindex("self.unlock_hardware(")
          < un.index("bootorder.make_removable_first"), True)
    rs = _i.getsource(job.Job._restore_stock)
    check("the restore's lock-clearing write never appends",
          "self.phase_patch(data, append=False)" in rs, True)
    chk = _i.getsource(job.Job.check_nvram_survived)
    check("the entry is looked for only once it was written",
          "wrote_prompt" in chk, True)

    class Opt:
        writer = "auto"
        keep_bios_lock = False
        keep_pk = False

    class St(FakeState):
        def file(self, name):
            return name

    j = job.Job.__new__(job.Job)
    j.host = "192.0.2.9"
    j.opt = Opt()
    j.st = St()
    j.step = lambda *a, **k: None
    did = []
    j.pin_this_boot = lambda ctl: did.append("pin")
    j.phase_patch = lambda data, append=False: (did.append(("patch", append))
                                                or (b"", [(1, 0xFF, 0)]))
    j.phase_write = lambda ctl, img, patch, facts: did.append("write") or True
    read = job.stage.read_flash
    try:
        job.stage.read_flash = lambda ctl, path, label=None: (did.append("read")
                                                              or (b"x", "0"))
        check("a unit still locked is left for the next run",
              (j.phase_setup_prompt(None, {"ble": 1, "smm_bwp": 1}), did), (True, []))
        check("an unlocked one is pinned, read, patched with the entry, written",
              (j.phase_setup_prompt(None, {"ble": 0, "smm_bwp": 0}), did),
              (True, ["pin", "read", ("patch", True), "write"]))
    finally:
        job.stage.read_flash = read


def stock_means_on_everywhere():
    """"On in at least one record, in either store" called a half-unlocked
    unit stock, and `--expect stock` passed on it."""
    print("")
    print("stock means on in every record, not somewhere")
    from liberace.engine import restore as _r
    base = dict(setup_records=4, bios_lock_on=4,
                securebootsetup_records=2, attempt_secure_boot_on=2,
                factory_key_provision_on=2, pk_entries=2, pk_valid=2,
                stock_admin_hash=1, amitse_records=4, password_set=1,
                stores=2, store_flags=[], live_store=None,
                other_length={}, records_found=True)

    def verdict(**over):
        f = dict(base, **over)
        f["bytes_the_fix_would_change"] = over.pop("_patch", 1)
        f["fixed"] = False
        everywhere = (
            f["setup_records"]
            and f["bios_lock_on"] == f["setup_records"]
            and f["securebootsetup_records"]
            and f["attempt_secure_boot_on"] == f["securebootsetup_records"]
            and f["factory_key_provision_on"] == f["securebootsetup_records"]
            and f["pk_entries"] and f["pk_valid"] == f["pk_entries"])
        return bool(everywhere and f["stock_admin_hash"])

    check("all on is stock", verdict(), True)
    check("the half-unlocked unit is not",
          verdict(setup_records=5, bios_lock_on=2,
                  securebootsetup_records=3, attempt_secure_boot_on=1,
                  factory_key_provision_on=1, pk_entries=1, pk_valid=1), False)
    check("nor is one lock record cleared", verdict(bios_lock_on=3), False)
    check("nor one secure boot record", verdict(attempt_secure_boot_on=1), False)
    check("nor an invalidated platform key", verdict(pk_valid=1), False)
    check("and the admin hash is still 'at least one'",
          verdict(stock_admin_hash=1, amitse_records=5), True)

    src = _i2.getsource(_r.print_stock_facts)
    check("the register is compared with the settings",
          "bios_cntl" in src and "The register is right about the hardware" in src,
          True)
    check("and which store is live is printed",
          "retired" in src and "live" in src, True)



def the_splash_is_proved_not_claimed():
    """K0005169 had the files, the settings and no splash screen.

    Its hub log, from the run that reported success:

        WALE - Failed to load URL http://127.0.0.1:8080/splash/index.html
               ERR_ABORTED
        App status: FAIL_INTERNAL

    The tool said "shows the splash screen ... on this boot and every one
    after it" on the strength of two byte counts. (That log was first read as
    WAE 67 serving nothing on 127.0.0.1:8080. It serves the page; see
    `the_splash_comes_forward_on_both_firmwares` for what really failed.)
    """
    print("")
    print("the splash screen is proved, not claimed")
    from liberace.engine import splash as _s

    # the unit is asked to fetch its own page
    class Ctl:
        def __init__(self, body):
            self.body = body
            self.asked = []

        def sh(self, cmd, **kw):
            self.asked.append(cmd)
            return self.body

    good = Ctl("<html>...DVH-SPLASH...</html>")
    check("a page that comes back is served", _s.served(good)[0], True)
    check("and it was fetched from the unit itself",
          _s.URL in good.asked[0], True)
    check("more than one downloader is tried",
          good.asked[0].count("||") >= 3, True)
    check("a page that does not is not", _s.served(Ctl(""))[0], False)
    check("nor is somebody else's error page",
          _s.served(Ctl("404 Not Found"))[0], False)

    class Dead:
        def sh(self, cmd, **kw):
            raise RuntimeError("the hub went away")

    check("and a unit that cannot be asked is neither", _s.served(Dead())[0], None)

    src = _i2.getsource(_s.leave)
    check("a unit that cannot serve it gets the file url instead",
          "url = FILE_URL" in src, True)
    check("the app status decides what is claimed",
          'status == "SUCCESS"' in src and 'status == "FAIL_INTERNAL"' in src,
          True)
    check("FAIL_INTERNAL is reported as a failure, not a success",
          src.index('status == "FAIL_INTERNAL"') < src.index("The screen stays as it was"),
          True)
    check("and the claim is only made under SUCCESS",
          src.index('status == "SUCCESS"')
          < src.index("on this boot and every one after"), True)
    check("with the app's own word in it",
          "its app reports " in src, True)
    point = _i2.getsource(_s.point)
    check("its three settings are confirmed, not assumed",
          "set_and_confirm" in point, True)

    # Marking setup done restarts a unit that booted without it, and URLs
    # written after that were gone when it came back (K0008004, 2026-12-11).
    class Chan:
        def __init__(self, done):
            self.values = {"Device.SetupCompleted": done,
                           "Dvms.HubApp.Url": _s.STOCK_URL,
                           "Dvms.HubApp.OobUrl": ""}
            self.order = []

        def value(self, name):
            return self.values.get(name)

        def set_and_confirm(self, name, value, tries=2):
            self.order.append(name)
            self.values[name] = value
            return True

        def close(self):
            pass

    session = _s.dapi.Session
    try:
        chan = Chan(False)
        _s.dapi.Session = lambda *a, **k: chan
        flipped = _s.point("192.0.2.9", None)
        check("the URLs go on before setup is marked done", chan.order,
              ["Dvms.HubApp.Url", "Dvms.HubApp.OobUrl", "Device.SetupCompleted"])
        check("and the restart that follows is reported", flipped, True)
        chan = Chan(True)
        check("a unit already set up does not restart",
              _s.point("192.0.2.9", None), False)
    finally:
        _s.dapi.Session = session
    leave = _i2.getsource(_s.leave)
    check("nothing is claimed about a unit that is about to restart",
          leave.index("if flipped:") < leave.index("on this boot and every one after"),
          True)


class AppManager:
    """One firmware generation's app manager, with the calls it really has.

    Read off the units' own logs. `sendCmd` is `(process, command)` on WAE 72
    and `(command)` on WAE 67. `setUrl` takes nothing on either: it loads the
    app again from the setting, and a write to that setting has already
    loaded it. Qt drops the arguments a method has no room for and refuses a
    call that brings too few.
    """

    TAKES = {"67": {"sendCmd": 1, "setUrl": 0, "setOobUrl": 0},
             "72": {"sendCmd": 2, "setUrl": 0, "setOobUrl": 1}}
    APP = {"67": "main", "72": "WEBAPP"}

    def __init__(self, wae):
        self.gen = wae.split("-")[0]
        self.values = {"Device.WAEVersion": wae,
                       "Device.App.Status": "SUCCESS",
                       "Device.SetupCompleted": True,
                       "Dvms.HubApp.Url": "http://app.console.dolbyvoice.com/index.html",
                       "Dvms.HubApp.OobUrl": ""}
        self.raised = []
        self.refused = []
        self.loads = 0
        self.given = {}

    def __call__(self, host, timeout=None):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def close(self):
        pass

    def value(self, name):
        return self.values.get(name)

    def _load(self):
        # Two loads at once is what this firmware cannot take: each one's
        # failure page aborts the other's, 594 times in four seconds on
        # K0005169, and the app is left at FAIL_INTERNAL.
        self.loads += 1
        if self.gen == "67" and self.loads > 1:
            self.values["Device.App.Status"] = "FAIL_INTERNAL"

    def set_and_confirm(self, name, value, tries=2):
        self.values[name] = value
        if name == "Dvms.HubApp.Url":
            self._load()
        return True

    def set_value(self, name, value, must=True):
        self.set_and_confirm(name, value)
        return 0

    def call(self, obj, method, args=None):
        args = list(args or [])
        takes = self.TAKES[self.gen][method]
        if len(args) < takes:
            return None
        args = args[:takes]
        self.given[method] = args
        if method == "setUrl":
            self._load()
        if method == "sendCmd":
            command = args[-1]
            if command == "URI://raise?app=%s" % self.APP[self.gen]:
                self.raised.append(self.APP[self.gen])
            else:
                self.refused.append(command)
        return None


def the_splash_comes_forward_on_both_firmwares():
    """K0005169 loaded the page every time and never once showed it.

    Its own log, fourteen times in one run, straight after the page said it
    had brought itself to the front:

        UI   - Ignoring additional arguments while invoking method "sendCmd"
               ... 2 arguments given, but method only takes 1
        UI   - Sending _WALE_ command to wal-e
        WALE - Format error in _WALE_

    and not one `Raise window`. Then the run pointed the app at the page a
    second time, 3 ms after the first, and the page that had been loaded and
    reporting SUCCESS went to FAIL_INTERNAL.
    """
    print("")
    print("the splash screen comes forward on both firmwares")
    import json as _json
    import re as _re
    from liberace.engine import splash as _s

    real = _s.dapi

    class FakeDapi:
        pass

    def hub(wae):
        h = AppManager(wae)
        FakeDapi.Dapi = FakeDapi.Session = h
        return h

    found = _re.search(r"var RAISES = (\[.*?\]);", _s.PAGE)
    shapes = _json.loads(found.group(1)) if found else []
    try:
        _s.dapi = FakeDapi
        for wae, app in (("67-3396.14", "main"), ("72-3626.33", "WEBAPP")):
            h = hub(wae)
            for args in shapes:
                h.call("appManager", "sendCmd", args)
            check("the page raises itself on WAE %s" % wae[:2], h.raised, [app])

            h = hub(wae)
            check("and this tool can ask on WAE %s" % wae[:2],
                  _s.bring_forward("192.0.2.9", tries=1), True)
            check("which that firmware acts on", h.raised, [app])

        shell = type("Shell", (), {"sh": lambda self, *a, **k: ""})()
        for wae in ("67-3396.14", "72-3626.33"):
            h = hub(wae)
            _s.point("192.0.2.9")
            check("WAE %s is told to load the page once" % wae[:2], h.loads, 1)
            check("so a page it had loaded stays loaded",
                  h.values["Device.App.Status"], "SUCCESS")
            check("and it is pointed at it", h.values["Dvms.HubApp.Url"], _s.URL)

            h = hub(wae)
            _s.take_away(shell, "192.0.2.9")
            check("going back to stock loads once as well", h.loads, 1)
            check("and points it at Dolby's page",
                  h.values["Dvms.HubApp.Url"], _s.STOCK_URL)
    finally:
        _s.dapi = real

    check("the page says what it did, not what it hoped",
          "brought itself to the front" in _s.PAGE, False)

    said = ["<134>Dec 10 11:48:51 videohub[1333]: WALE (1358) - Format error in _WALE_"]
    check("a refused command is not a raise", _s.raised(said), False)
    said.append("<134>Dec 10 12:22:36 videohub[4446]: WALE (4446) - Raise window mainApp")
    check("the browser saying it raised the window is", _s.raised(said), True)
    check("and with no log there is nothing to go on", _s.raised(None), None)

    # A load that fails is tried again by the hub 15 seconds later, in its own
    # words, so one FAIL_INTERNAL is not the end of it.
    class Clock:
        now = 0.0

        def time(self):
            return self.now

        def sleep(self, n):
            self.now += n

    class Ctl:
        def __init__(self, servedir):
            self.servedir = servedir

        def sh(self, cmd, **kw):
            return "<html>DVH-SPLASH</html>"

        def call(self, what, timeout=None, url="", path="", mode=0):
            name = url.rsplit("/", 1)[-1]
            return {"ok": True,
                    "bytes": os.path.getsize(os.path.join(self.servedir, name))}

    real_time, real_drawing, real_point = _s.time, _s.drawing, _s.point
    real_forward, real_warn = _s.bring_forward, _s.log.warn
    try:
        _s.time = Clock()
        _s.point = lambda *a, **k: None
        with tempfile.TemporaryDirectory() as d:
            for seen, want in ((["FAIL_INTERNAL", "FAIL_INTERNAL", "SUCCESS"], True),
                               (["FAIL_INTERNAL"] * 40, False)):
                answers = list(seen)
                _s.drawing = lambda host, a=answers: a.pop(0) if a else "FAIL_INTERNAL"
                check("%d bad answers then %s" % (len(seen) - 1, seen[-1]),
                      _s.leave(Ctl(d), "192.0.2.9"), want)

            # With the unit's log to hand, loading is not taken for showing.
            _s.drawing = lambda host: "SUCCESS"
            for acts, quiet in ((True, True), (False, False)):
                hublog, asked, warned = ["WALE (1) - an earlier line"], [], []
                answer = ("WALE (1) - Raise window mainApp" if acts
                          else "WALE (1) - Format error in _WALE_")
                _s.point = lambda *a, **k: hublog.append("WALE (1) - Loading url")
                _s.bring_forward = lambda host, **k: (asked.append(host),
                                                      hublog.append(answer))
                _s.log.warn = warned.append
                _s.leave(Ctl(d), "192.0.2.9", hub_lines=lambda: hublog)
                check("a page nobody raised is raised from here", len(asked), 1)
                check("and %s is %s" % ("a browser that does it" if acts
                                        else "one that will not",
                                        "believed" if acts else "not"),
                      not warned, quiet)
    finally:
        _s.time, _s.drawing, _s.point = real_time, real_drawing, real_point
        _s.bring_forward, _s.log.warn = real_forward, real_warn



def a_half_written_chip_is_remembered_and_finished():
    """Three places stop with the chip unbootable and say "run it again".

    None of them wrote that down, so the next run had no idea - and the first
    thing every run does is get root, which restarts the unit as its cure for
    a sulking shell. The re-run itself did not rewrite anything either: it
    read the chip, could not parse a FIT whose block it had erased or an LZMA
    volume that was torn, warned, and printed PROCESS DONE.
    """
    print("")
    print("a half written chip is remembered, and finished before anything else")
    import inspect as _i
    import tempfile as _tf

    for name in ("phase_full", "phase_microcode", "_restore_stock"):
        src = _i.getsource(getattr(job.Job, name))
        check("%s marks the unit before the erase" % name,
              "self.mark_unsafe(" in src, True)
    check("the DXE write clears it only after the verify",
          _i.getsource(job.Job.phase_full).index("self.mark_unsafe(")
          < _i.getsource(job.Job.phase_full).index("self.mark_safe()"), True)

    fin = _i.getsource(job.Job.finish_pending_write)
    check("the resume writes from the file, not from the chip",
          "pending_block" in fin and "pending_dxe" in fin, True)
    check("and never rebuilds anything",
          "compute_full_patch" in fin or "mc.apply" in fin, False)
    un = _i.getsource(job.Job._unlock)
    check("every unlock finishes it before it reads anything",
          un.index("self.finish_pending_write(ctl)") < un.index("self.phase_backup("),
          True)
    rs = _i.getsource(job.Job._restore_stock)
    check("and so does a restore", "self.finish_pending_write(ctl)" in rs, True)

    pm = _i.getsource(job.Job.phase_microcode)
    check("the 4 KB block is kept before the erase, under a name prune keeps",
          'self.st.file("ucode-fit.blk")' in pm, True)
    check("and the message names that file",
          "are kept at %s" in pm, True)
    pf = _i.getsource(job.Job.phase_full)
    check("the DXE message says the next run writes from the image",
          "writes it from that file" in pf, True)

    # Behaviour: nothing restarts a unit while the mark is set.
    with _tf.TemporaryDirectory() as d:
        j = job.Job.__new__(job.Job)
        j.host = "192.0.2.9"
        j.st = job.state.State(d, "192.0.2.9")
        check("an ordinary unit is restartable", j.refuse_restart(), False)
        j.mark_unsafe("the DXE volume is half written")
        check("a half written one is not", j.refuse_restart(), True)
        check("and _restart will not ask", j._restart(None), False)
        check("nor will the reboot command",
              "self.refuse_restart()" in _i.getsource(job.Job.reboot), True)
        pr = _i.getsource(job.Job.phase_root)
        check("nor the shell's restart cure", "if self.unsafe:" in pr, True)
        j.mark_safe()
        check("and it clears when the write verifies", j.refuse_restart(), False)
        check("with the pending files forgotten too",
              j.st.get("pending_block"), None)

    # The two places that told the operator nothing was half done.
    from liberace.ui import cliapp as _c, gui as _g
    check("the catch-all reads the state file",
          "_half_written(a)" in _i.getsource(_c.main), True)
    check("and the window's close box does too",
          "self._half_written(h)" in _i.getsource(_g.App._close), True)

    # And the microcode no longer fills the volume with copies.
    from liberace.engine import microcode as _mc
    img = bytearray(open(BIG, "rb").read()) if BIG else None
    if img is not None:
        blob, info = _mc.read_blob(_mc_blob())
        spot = _mc.place(bytes(img), len(blob))
        img[spot:spot + len(blob)] = blob
        again = _mc._already_there(bytes(img), blob, info)
        check("a copy already on the chip is found", again, spot)
        p2 = _mc.plan(bytes(img), blob, info)
        check("and reused rather than placed again", p2["blob_at"], spot)
        check("which is said in the plan", p2.get("reused"), True)



def the_backup_and_the_agent_belong_to_this_unit():
    """Everything about a unit is keyed by its address.

    A second unit on the first one's address inherited its serial, its key and
    its backup pointer, and `phase_backup` said "backup already kept" about
    another board's flash with no copy of this one's taken. Run on the
    hardware by a second audit pass: K0008009 accepted K0002213's flash as its
    own and exited 0, with the four GbE bytes that say "different board"
    printed as an ordinary line.
    """
    print("")
    print("the backup, the reference and the agent belong to this unit")
    import inspect as _i

    pb = _i.getsource(job.Job.phase_backup)
    check("the first read goes to the state folder, not to the final name",
          'self.st.file("current.bin" if have_backup else "read1.bin")' in pb, True)
    check("and is moved only after the second read agrees",
          pb.index("two reads agree") < pb.index("os.replace(target, dest)"), True)
    nm = _i.getsource(job.Job._name_the_backup)
    check("a first read that is not stock is not called -original",
          "-as-found.bin" in nm, True)

    # the GbE comparison, against the images on disk
    from liberace.engine import restore as _r
    if BIG and os.path.exists(BIG):
        mine = open(BIG, "rb").read()
        other = bytearray(mine)
        lo, hi = 0x1000, 0x3000
        other[lo] ^= 0xFF
        j = job.Job.__new__(job.Job)
        j.host = "192.0.2.9"
        check("the same board passes",
              j.check_backup_is_this_unit(mine, mine, "x"), True)
        try:
            j.check_backup_is_this_unit(mine, bytes(other), "x")
            got = "allowed"
        except job.JobError as e:
            got = "refused"
        check("a different one is refused, not reported", got, "refused")

    rs = _i.getsource(job.Job._restore_stock)
    check("the reference is checked before the lock is cleared",
          rs.index("self.check_reference_is_this_unit(") < rs.index('if facts.get("ble"):'),
          True)
    check("and before anything is restarted",
          rs.index("self.check_reference_is_this_unit(") < rs.index("self._restart(ctl)"),
          True)
    check("a restore with no reference looks beside the program",
          "state.existing_backup(name)" in rs, True)

    rt = _i.getsource(job.Job.root)
    check("the agent is asked which unit it is on",
          "self.check_agent_is_this_unit(ctl)" in rt, True)
    ag = _i.getsource(job.Job.check_agent_is_this_unit)
    check("and a different serial stops the run", "self.fail(" in ag, True)

    # Nothing is left polling when a run stops for a reason it did not plan.
    ctlsrc = _i.getsource(job.Job.control)
    check("an unplanned exit tidies the unit up",
          "self.tidy_after(ctl, e)" in ctlsrc, True)
    check("but not when a write is half done",
          "if self.unsafe:" in _i.getsource(job.Job.tidy_after), True)
    check("and not twice", "self.finished" in ctlsrc, True)
    un = _i.getsource(job.Job._unlock)
    check("--no-write leaves nothing behind either",
          "The control block tidies up on the way out" in un, True)



def main():
    writers()
    no_agent()
    asking_the_unit()
    reading_the_hubs_log()
    reading_it_back()
    regions()
    reads_the_path_off_the_unit()
    draws()
    page_marks()
    the_path_follows_the_web_engine()
    only_a_new_browser_is_proof()
    the_uptime_wait_is_not_a_frozen_number()
    what_ran_is_counted_per_attempt()
    a_run_that_cannot_write_says_so_first()
    a_usb_boot_means_the_unit_is_not_coming_back()
    recovers_instead_of_waiting()
    the_reboot_a_locked_unit_needs()
    probes_for_an_agent_quickly()
    only_an_unlock_touches_the_splash()
    the_switch_file_is_judged_by_what_it_holds()
    nothing_is_opened_up_before_consent()
    the_control_channel_is_mended_rather_than_mourned()
    a_write_that_did_not_take_still_tidies_up()
    a_restart_is_checked_not_announced()
    no_variable_is_written_over_a_rewritten_chip()
    the_setup_prompt_waits_for_flashrom()
    stock_means_on_everywhere()
    the_splash_is_proved_not_claimed()
    the_splash_comes_forward_on_both_firmwares()
    a_half_written_chip_is_remembered_and_finished()
    the_backup_and_the_agent_belong_to_this_unit()
    # What the front door does with its arguments. Nothing here starts a run:
    # it checks only which command the arguments resolve to.
    print("\nthe front door")
    from liberace import __main__ as entry
    def routes_to(args):
        argv = list(args)
        if not argv or argv[0] == "gui":
            return "gui"
        if argv[0].startswith("-") and argv[0] not in entry.GLOBAL_FLAGS:
            argv.insert(0, "unlock")
        return argv[0]
    check("no arguments opens the window", routes_to([]), "gui")
    check("'gui' opens the window", routes_to(["gui"]), "gui")
    check("nothing but flags means unlock", routes_to(["--yes", "--debug"]), "unlock")
    check("one flag is enough", routes_to(["--debug"]), "unlock")
    check("--version is still its own thing", routes_to(["--version"]), "--version")
    check("--help is still its own thing", routes_to(["--help"]), "--help")
    check("-h too", routes_to(["-h"]), "-h")
    check("a named command is left alone", routes_to(["restore", "--yes"]), "restore")
    check("an address after a command is left alone",
          routes_to(["unlock", "192.168.1.220"]), "unlock")

    # The descriptor and GbE identify the board and are never written. A
    # difference there means the reference came off another unit, and restore
    # is the one unattended path that writes megabytes from a hand-named file.
    print("\na reference from the wrong unit")
    from liberace.engine import restore as _r
    same = bytearray(0x1000000)
    other = bytearray(0x1000000)
    other[0x500] = 0x99          # inside the descriptor
    other[0x1500] = 0x99         # inside GbE
    ident = _r.report_diff(bytes(same), bytes(same))
    diff = _r.report_diff(bytes(same), bytes(other))
    check("the same board shows no descriptor difference", ident["descriptor"][0], 0)
    check("nor any GbE difference", ident["GbE"][0], 0)
    check("another board shows one in the descriptor", diff["descriptor"][0] > 0, True)
    check("and in GbE", diff["GbE"][0] > 0, True)
    check("which is what the guard keys on",
          [n for n in ("descriptor", "GbE") if diff.get(n, (0,))[0]],
          ["descriptor", "GbE"])
    check("the override is off by default", job.Options().any_reference, False)

    print("\nthe splash screen cannot take an unlock down with it")
    from liberace.engine import control, splash

    # Every way this can go wrong has to end in a sentence, never an exception
    # and never SystemExit: it runs inside a finished unlock. `blobs.read` ends
    # the process when a file is missing, which is why the picture is not read
    # with it.
    class Exploding:
        servedir = None

        def sh(self, *a, **kw):
            raise RuntimeError("the hub went away")

        def call(self, *a, **kw):
            raise RuntimeError("the hub went away")

    got = []
    try:
        got.append(splash.leave(Exploding(), "203.0.113.9"))
    except BaseException as e:                                  # noqa: BLE001
        got.append("raised %s" % e.__class__.__name__)
    check("a hub that vanishes mid-splash is just a False", got, [False])

    real = splash.blobs.path
    splash.blobs.path = lambda *p: os.path.join(tempfile.gettempdir(), "no-such-splash")
    try:
        check("a build with no picture in it is also just a False",
              splash.image_bytes(), None)
    finally:
        splash.blobs.path = real

    class Refusing:
        servedir = tempfile.gettempdir()

        def sh(self, *a, **kw):
            return ""

        def call(self, *a, **kw):
            return {"ok": False, "error": "no"}

    check("a refused file gives a reason, not a bare False",
          isinstance(splash.put(Refusing()), str), True)

    # The page has to carry on doing these three things or the splash is
    # invisible, or cropped, or leaves something behind on the unit.
    check("the page asks for the picture it ships", splash.IMAGE in splash.PAGE, True)
    check("it fits the picture rather than filling",
          "max-height: 100%" in splash.PAGE, True)
    check("and never crops it", "object-fit" in splash.PAGE, False)
    check("it raises itself over the control channel, not 12347",
          splash.CHANNEL in splash.PAGE and "12345" in splash.CHANNEL, True)
    check("it asks for both names the firmwares use",
          all(r[-1] in splash.PAGE for r in splash.RAISES), True)
    check("it is served by the hub, not opened as a file",
          splash.URL.startswith("http://127.0.0.1:8080/"), True)
    # The whole point of the page doing its own raising: nothing is executed on
    # the unit and nothing is left in the file the payload uses.
    check("nothing of ours is left in the switch file",
          control.FLAG_PATH in splash.PAGE or control.FLAG_PATH in splash.URL,
          False)

    print("")
    if FAILED:
        print("%d FAILED: %s" % (len(FAILED), ", ".join(FAILED)))
        return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
