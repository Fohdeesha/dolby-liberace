"""Several units at once must not share a control port.

It must also be impossible to run two copies against ONE unit, which is the
case that could corrupt a flash rather than merely confuse a run.

`ThreadingHTTPServer` sets `allow_reuse_address`, so without turning it off a
second server asking for a port that is already serving binds it anyway - and
then two runs share a port, each agent's requests land on whichever server
accepts first, the runid check tells the wrong agent to stand down, and both
runs break. Measured on 2026-12-05 before the fix: two Controls asked for 8399
and both reported 8399.

usage: python -I tests/test_concurrency.py
"""
import os
import sys
import shutil
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from liberace.engine import control, log, state  # noqa: E402

FAILED = []


def check(name, got, want):
    ok = got == want
    print("  %-46s %-14s %s" % (name, got, "ok" if ok else "WANTED %s" % (want,)))
    if not ok:
        FAILED.append(name)


# TEST-NET-3, reserved for documentation: it can never be an address somebody
# is really working on. A real one here made the suite fail while a run was in
# flight, which proved the lock and broke the tests.
LOCK_A, LOCK_B = "203.0.113.10", "203.0.113.11"


def main():
    log.VERBOSE = False
    base = 8450
    made = []
    # Removed afterwards: 231 of these were found left in the operator's temp
    # folder, which costs him seconds of every sign-in.
    dirs = []
    try:
        for i in range(3):
            d = tempfile.mkdtemp(prefix="liberace-test-")
            dirs.append(d)
            made.append(control.Control("192.168.1.%d" % (220 + i), port=base,
                                        servedir=d, uploaddir=d,
                                        runid="run%04d" % i))
        for c in made:
            c.__enter__()

        ports = [c.port for c in made]
        check("three units get three ports", len(set(ports)), 3)
        check("the first takes the port it asked for", ports[0], base)
        check("the others step past it", sorted(ports), [base, base + 1, base + 2])
        for c in made:
            check("each payload names its own port %d" % c.port,
                  (":%d/" % c.port) in c.payload(), True)
            check("each run has its own id", len(c.runid) > 0, True)
        check("the run ids are distinct", len({c.runid for c in made}), 3)
        # Two runs on the SAME unit is the dangerous one: two agents, two
        # reads, and one writing while the other reads. Different units are
        # fine and must stay fine.
        with state.one_at_a_time(LOCK_A):
            try:
                with state.one_at_a_time(LOCK_A):
                    check("the same unit twice is refused", "it was allowed", True)
            except state.Busy:
                check("the same unit twice is refused", True, True)
            try:
                with state.one_at_a_time(LOCK_B):
                    check("a different unit at the same time is fine", True, True)
            except state.Busy:
                check("a different unit at the same time is fine", "refused", True)
        try:
            with state.one_at_a_time(LOCK_A):
                check("and it is free again once the first one finishes", True, True)
        except state.Busy:
            check("and it is free again once the first one finishes", "still held", True)
        # A blocked port looks exactly like a slow network: nothing happens.
        # The difference is that nothing has even fetched the agent, and that
        # is knowable in seconds rather than after the whole retry ladder.
        print("")
        seen = []
        log.add_listener(lambda host, line: seen.append(line))
        try:
            c = made[0]
            c.agent_fetches = 0
            c.wait_hello(timeout=3, hint_after=1)
            said = "\n".join(seen)
            check("nothing reaching us gets explained",
                  "nothing has come back from the hub" in said, True)
            check("and the port is named", ":%d" % c.port in said, True)
            check("and it says how to open it",
                  ("New-NetFirewallRule" in said) or ("ufw allow" in said), True)
            check("and it keeps waiting rather than giving up",
                  "still waiting" in said, True)

            del seen[:]
            c.agent_fetches = 3          # the hub did reach us, so it is not the firewall
            c.wait_hello(timeout=3, hint_after=1)
            said = "\n".join(seen)
            check("a hub that did reach us is not diagnosed at all",
                  "nothing has come back from the hub" in said, False)
        finally:
            del log._listeners[:]

    finally:
        for c in made:
            try:
                c.__exit__()
            except Exception:
                pass
        for d in dirs:
            shutil.rmtree(d, ignore_errors=True)

    print("")
    if FAILED:
        print("%d FAILED: %s" % (len(FAILED), ", ".join(FAILED)))
        return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
