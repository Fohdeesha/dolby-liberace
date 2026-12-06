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

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from liberator.engine import job, restore  # noqa: E402

FAILED = []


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
        from liberator.engine import control
        return control.why_nothing_came_back(
            "%s:%d" % (self.advertise, self.port), self.port,
            hub_answers=self.hub_answers)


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


def no_agent():
    print("\nwhy no agent turned up")
    j = job.Job.__new__(job.Job)
    j.host = "192.168.1.220"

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


def main():
    writers()
    no_agent()
    regions()
    # What the front door does with its arguments. Nothing here starts a run:
    # it checks only which command the arguments resolve to.
    print("\nthe front door")
    from liberator import __main__ as entry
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
    from liberator.engine import restore as _r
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

    print("")
    if FAILED:
        print("%d FAILED: %s" % (len(FAILED), ", ".join(FAILED)))
        return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
