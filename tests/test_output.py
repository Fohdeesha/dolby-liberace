"""The console must not be able to end a run.

The hub's output is decoded with errors="replace", so it can contain U+FFFD, and
a Windows console is cp1252 in a great many locales - where U+FFFD cannot be
encoded at all. Before this was fixed, one noisy line from the hub raised
UnicodeEncodeError out of `print`, which could land between a flash write and its
verify. A mangled character in a progress line costs nothing; an exception there
costs a great deal.

usage: python -I tests/test_output.py
"""
import io
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from liberace.engine import log  # noqa: E402

FAILED = []


def check(name, got, want):
    ok = got == want
    print("  %-50s %-14s %s" % (name, str(got)[:14], "ok" if ok else "WANTED %s" % (want,)))
    if not ok:
        FAILED.append(name)


def through(encoding, text, fn=None):
    """Send one message through a stream of that encoding; return what landed."""
    real = sys.stdout
    sys.stdout = io.TextIOWrapper(io.BytesIO(), encoding=encoding, newline="")
    raised = None
    try:
        (fn or log.info)(text)
        sys.stdout.flush()
        raw = sys.stdout.buffer.getvalue()
    except Exception as e:          # noqa: BLE001 - the point is to catch anything
        raised = e
        raw = b""
    finally:
        sys.stdout = real
    return raised, raw


def main():
    log.VERBOSE = True
    hard = "the hub said ���, a dash — and a tick ☑"

    print("a cp1252 console, which is the Windows default in many locales")
    for name, fn in (("info", log.info), ("ok", log.ok), ("warn", log.warn),
                     ("fail", log.fail), ("step", log.step), ("debug", log.debug)):
        raised, raw = through("cp1252", hard, fn)
        check("log.%s survives" % name, raised, None)
        check("  and still wrote something", len(raw) > 0, True)

    print("\nan ascii console, which is about as hostile as it gets")
    raised, raw = through("ascii", hard)
    check("survives ascii", raised, None)
    check("and the replacement is readable", b"the hub said" in raw, True)

    print("\nutf-8 keeps the characters")
    raised, raw = through("utf-8", hard)
    check("survives utf-8", raised, None)
    check("and keeps them intact", "—" in raw.decode("utf-8"), True)

    print("\na stream that cannot be written to at all")
    real = sys.stdout

    class Dead:
        encoding = "cp1252"

        def write(self, *a):
            raise OSError("stream is closed")

        def flush(self):
            raise OSError("stream is closed")

        def isatty(self):
            return False

    sys.stdout = Dead()
    raised = None
    try:
        log.info("anything at all")
    except Exception as e:          # noqa: BLE001
        raised = e
    finally:
        sys.stdout = real
    check("a dead stream does not raise either", raised, None)

    print("")
    print("nothing the tool writes beside itself can be committed")
    import fnmatch
    import time

    from liberace.engine import diagnose, state
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    pats = [ln.strip() for ln in
            io.open(os.path.join(root, ".gitignore"), encoding="utf-8")
            if ln.strip() and not ln.startswith("#")]

    def ignored(name):
        return any(fnmatch.fnmatch(name, p.rstrip("/")) for p in pats)

    stamp = time.strftime("%Y%m%d-%H%M%S")
    check("the backups folder is ignored", ignored(state.BACKUPS), True)
    check("a run log is ignored",
          ignored(os.path.basename(state.logfile_path(stamp))), True)
    check("a diagnosis is ignored", ignored(diagnose.NAME % stamp), True)
    check("something else is not", ignored("README.md"), False)
    # The names this project used before it was renamed. Those files are still
    # in the working folder of anyone who ran an earlier build, and a run log
    # opens by saying it holds the unit's CLI password and power user key - so
    # a rename must never make them committable again.
    for old in ("dolby-liberator-backups",
                "dolby-liberator-20261207-043318.log",
                "dolby-liberator-diagnosis-20261207-043317.txt"):
        check("still ignored under the old name: %s" % old.split("-2")[0],
              ignored(old), True)

    print("")
    if FAILED:
        print("%d FAILED: %s" % (len(FAILED), ", ".join(FAILED)))
        return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
