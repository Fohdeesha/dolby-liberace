"""Hammer one unit: stock -> unlock -> stock -> unlock, as many times as asked.

This is the only honest way to know the tool is solid. Each cycle does the whole
thing both ways and checks the unit's state between the halves, so a failure is
pinned to a step rather than noticed later.

Every cycle writes its own log. The summary at the end says which step failed and
how long each took, and the exit code is the number of failed cycles.

usage: python -I tests/cycle.py HOST REFERENCE.bin [cycles] [--password PW] [--mode full]
"""
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOOL = os.path.join(ROOT, "dolby-liberace.py")
LOGS = os.environ.get("CYCLE_LOGS") or r"C:\work\liberace-cycles"


# Set LIBERACE_EXE to drive the built one-file binary instead of the source.
# That is the only way to know the thing people are actually given works: the
# frozen build finds its staged files through sys._MEIPASS, which the source
# never exercises.
EXE = os.environ.get("LIBERACE_EXE")


def run(step, args, logpath):
    cmd = ([EXE] if EXE else [sys.executable, "-I", "-u", TOOL]) + args
    t0 = time.time()
    with open(logpath, "w", encoding="utf-8", newline="\n") as out:
        rc = subprocess.call(cmd, stdout=out, stderr=subprocess.STDOUT)
    took = time.time() - t0
    print("    %-12s rc=%-3d %6.0fs  %s" % (step, rc, took, os.path.basename(logpath)))
    return rc, took


def tail(path, n=3):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = [ln.rstrip() for ln in f if ln.strip()]
        return lines[-n:]
    except OSError:
        return []


def main():
    args = [a for a in sys.argv[1:]]
    pw = []
    if "--password" in args:
        i = args.index("--password")
        pw = ["--password", args[i + 1]]
        del args[i:i + 2]
    mode = []
    if "--mode" in args:
        i = args.index("--mode")
        mode = ["--mode", args[i + 1]]
        del args[i:i + 2]
    if len(args) < 2:
        print(__doc__)
        return 2
    host, reference = args[0], args[1]
    cycles = int(args[2]) if len(args) > 2 else 3

    os.makedirs(LOGS, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    results = []

    for n in range(1, cycles + 1):
        print("\n=== cycle %d of %d ===" % (n, cycles))
        steps = []

        def lg(name):
            return os.path.join(LOGS, "%s-c%02d-%s.log" % (stamp, n, name))

        # No --keep-payload: while the payload is in place the browser starts
        # another agent every few seconds, and each one used to kill the
        # holder of the slot over a stale heartbeat - which is what "the GUI's
        # watchdog kills it every 60-80 s" really was. Clearing the payload is
        # still the quiet way to run.
        rc, took = run("restore", ["restore", host, "--reference", reference,
                                   "--yes", "--debug"] + pw, lg("restore"))
        steps.append(("restore", rc, took, lg("restore")))
        if rc == 0:
            # No separate stock check: `restore` reads the chip back and
            # prints the five settings itself, so a second pass would only
            # be re-reading 16 MB to learn the same thing. The fixed state
            # is still checked independently, in its own process, below.
            rc3, t3 = run("unlock", ["unlock", host, "--yes", "--debug",
                                     "--no-boot-order"] + mode + pw, lg("unlock"))
            steps.append(("unlock", rc3, t3, lg("unlock")))
            if rc3 == 0:
                # `--expect fixed`, not a bare stockcheck: without it the exit
                # code is "stock or fixed", so this step passed on a unit the
                # unlock had not touched at all - a gate that cannot fail for
                # the reason it exists.
                rc4, t4 = run("check-fixed", ["stockcheck", host, "--expect",
                                              "fixed", "--debug"] + pw,
                              lg("check-fixed"))
                steps.append(("check-fixed", rc4, t4, lg("check-fixed")))

        failed = [s for s in steps if s[1] != 0]
        results.append((n, steps, failed))
        if failed:
            print("    FAILED at %s" % ", ".join(s[0] for s in failed))
            for name, rc, _, path in failed:
                for line in tail(path):
                    print("      | %s" % line[:150])

    print("\n================ summary ================")
    bad = 0
    for n, steps, failed in results:
        mark = "ok  " if not failed else "FAIL"
        print("cycle %2d  %s  %s" % (n, mark,
                                     "  ".join("%s %.0fs" % (s[0], s[2]) for s in steps)))
        if failed:
            bad += 1
    print("%d of %d cycles clean" % (len(results) - bad, len(results)))
    print("logs in %s" % LOGS)
    print("drove %s" % (EXE or ("the source at " + TOOL)))
    return bad


if __name__ == "__main__":
    sys.exit(main())
