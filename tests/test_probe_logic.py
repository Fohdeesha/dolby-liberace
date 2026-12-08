#!/usr/bin/env python3
"""What `probe` is entitled to conclude, which it has been wrong about before.

Every case here was a verdict the command actually printed about a real unit
and should not have:

  * "this unit's browser never rendered anything" after a run in which no
    switches were ever set, because the login returned a tuple and nothing
    noticed;
  * "nothing happened" for rounds whose settings never reached the hub,
    because its `core_services` was down for two of five rounds;
  * "no way of executing anything worked" after a run of one round that has no
    way of executing anything in it by design;
  * "renders, but nothing executed" on a unit whose shell DID run and whose
    only fault was that it could not download - which is a transport to fix,
    not a firmware that cannot be unlocked.

usage: python -I tests/test_probe_logic.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from liberace.engine import probe  # noqa: E402

FAILED = []


def check(name, got, want):
    ok = got == want
    print("  %-56s %s" % (name, "ok" if ok else "WANTED %r, GOT %r" % (want, got)))
    if not ok:
        FAILED.append(name)


def has(name, got, needle):
    check(name, needle in got, True)


def mk(name, can_exec=True, tested=True, **kw):
    r = probe.Round(name, "why", "sent", can_exec=can_exec)
    r.set_ok = r.drew_ok = tested
    for k, v in kw.items():
        setattr(r, k, v)
    return r


def switch_strings():
    """The rounds that are there to be watched must carry nothing else.

    `envprefix` and `envmark` exist to say which of our switches kills a
    renderer, so a script in the switch file would add tokens to the very thing
    being measured - and the file is read as a script by nothing in those
    rounds anyway.
    """
    from liberace.engine import control
    print("")
    print("the rounds that only watch")
    for name in probe.NEVER_SCRIPT:
        way = next(w for n, w, _ in probe.WAYS if n == name)
        sent = probe.switches(way, control.FLAG_PATH, "10.0.0.1", 8399, name=name)
        check("%s carries no script" % name, control.SCRIPT_PATH in sent, False)
        check("%s carries no trap" % name, "trap " in sent, False)
        check("%s names no subprocess path" % name,
              "browser-subprocess-path" in sent, False)
        check("%s is not counted as a way of executing anything" % name,
              mk(name, can_exec=False).can_exec, False)
    envmark = next(w for n, w, _ in probe.WAYS if n == "envmark")
    check("envmark is the two-word one", "MARK" in " ".join(envmark), True)


def main():
    switch_strings()
    print("")
    print("what one round says it did")
    check("a round nobody ran is not evidence",
          mk("renderer", tested=False).verdict,
          "NOT TESTED - the hub never took the switches")
    r = mk("renderer")
    r.set_ok, r.drew_ok = True, False
    has("nor one the unit was never given a page for", r.verdict, "NOT TESTED")
    has("a round that executed is the way in",
        mk("renderer", ran_script=1).verdict, "THE WAY IN")
    has("a shell that ran with no download is also a way in",
        mk("renderer", rendered=["x"], shell_ran=True).verdict,
        "THE WAY IN, but nothing could be downloaded")
    check("a round that only rendered is not",
          mk("renderer", rendered=["x"]).verdict, "renders, but nothing executed")
    # One round that kills every child leaves the launcher restarting the
    # browser, and the next round's restart can land in the middle of that -
    # measured, as `bind() ... Address already in use` in a real run's log. A
    # round that inherited that is not evidence about its own way in.
    dirty = mk("envprefix")
    dirty.started_clean = False
    check("a round that inherited a broken browser is not evidence",
          dirty.tested, False)
    check("and says so rather than reporting a result",
          dirty.verdict.startswith("NOT TESTED"), True)

    print("")
    print("what a whole run says about the unit")
    dirty = mk("renderer")
    dirty.started_clean = False
    how, what = probe._conclusion([mk("plain", can_exec=False, tested=False), dirty])
    check("a run of rounds that inherited a broken browser proves nothing",
          how, "fail")

    how, what = probe._conclusion([mk("plain", can_exec=False, tested=False),
                                   mk("renderer", tested=False)])
    check("a run where nothing was tried says so, loudly", how, "fail")
    has("and warns its own lines are not findings", what, "Do not read the lines above")

    how, what = probe._conclusion([mk("renderer", ran_script=1)])
    check("a run with a winner is an ok", how, "ok")
    has("and names it", what, "renderer")

    # The unit this exists for: its renderers run our shell, and not one byte
    # reached the control server. Before the trace file, this was reported as
    # "none of the ways of executing anything worked", which is the opposite
    # of the truth and sent the search off after another way in.
    how, what = probe._conclusion([
        mk("plain", can_exec=False, rendered=["x"]),
        mk("renderer", rendered=["x"], shell_ran=True,
           shell_said="sh: busybox: not found")])
    has("a shell that ran is reported as the way in working", what,
        "DOES run what we store for it")
    has("and what the unit said about the download is carried up", what,
        "busybox: not found")
    has("and it is not called a firmware that cannot be unlocked", what,
        "what failed is the transport")

    how, what = probe._conclusion([mk("plain", can_exec=False, rendered=["x"]),
                                   mk("renderer", rendered=["x"])])
    check("a unit that really ran nothing is still a warning", how, "warn")
    has("and says so", what, "none of the 1 ways")

    how, what = probe._conclusion([mk("plain", can_exec=False, rendered=["x"])])
    has("a run of harmless rounds only claims what it saw", what,
        "No way of executing anything was tried")

    print("\nthe subpath round, read the right way round")
    # --browser-subprocess-path with no prefix makes every child exec the
    # switch file, which has no execute bit: it breaks rendering on every
    # firmware, the one the unlock works on included. So a unit that still
    # renders with it set is one whose browser ignored the switch - and three
    # releases went the other way on exactly this round.
    how, what = probe._conclusion([mk("plain", can_exec=False, rendered=["x"]),
                                   mk("subpath", can_exec=False, rendered=["x"]),
                                   mk("renderer")])
    has("a unit that renders with it set is ignoring it", what,
        "ignoring that switch")
    how, what = probe._conclusion([mk("plain", can_exec=False, rendered=["x"]),
                                   mk("subpath", can_exec=False, rendered=[]),
                                   mk("renderer")])
    check("and one that stops rendering is not accused of that",
          "ignoring that switch" in what, False)

    print("\nevery round can be read back off the browser")
    from liberace.engine import control as _c
    for name, way, _why in probe.WAYS:
        sent = probe.switches(way, "/f", "10.0.0.1", 8399, name=name)
        if _c.AUTOMATION not in sent:
            FAILED.append("%s cannot be read back" % name)
    print("  %-56s %s" % ("each round carries the switch that opens the argv",
                          "ok" if not FAILED else "see above"))

    print("")
    if FAILED:
        print("%d FAILED: %s" % (len(FAILED), ", ".join(FAILED)))
        return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
