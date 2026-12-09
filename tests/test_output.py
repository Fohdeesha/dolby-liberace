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
    # A backup is written beside the program now, not in a folder beside it,
    # and run from this tree that is this folder. The directory pattern above
    # does not cover a loose file, so 16 MB of somebody's firmware would sit
    # in a public repository as an untracked file nobody had ignored.
    check("and so is a backup written beside the program",
          ignored("K0000009-original.bin"), True)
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

    print("\nthe program can still find what it wrote under its old name")
    import shutil
    import tempfile
    check("it remembers having been called something else",
          bool(state.WAS_CALLED), True)

    # Unpack folders: left under the old name by every run before the rename.
    # 6265 files and 317 MB of them on the machine this was found on, which the
    # new name could not see and nothing else would ever clear up.
    home = tempfile.mkdtemp(prefix="liberace-test-")
    try:
        old_env = {k: os.environ.pop(k, None)
                   for k in ("DOLBY_LIBERACE_HOME", "DOLBY_LIBERATOR_HOME",
                             "LOCALAPPDATA", "XDG_DATA_HOME")}
        os.environ["LOCALAPPDATA"] = home
        os.environ["XDG_DATA_HOME"] = home
        try:
            stale = os.path.join(state.data_root(state.WAS_CALLED[0]),
                                 "run", "_MEIold")
            os.makedirs(stale)
            open(os.path.join(stale, "x"), "w").close()
            os.utime(stale, (0, 0))
            check("an unpack folder under the old name is swept",
                  state.sweep_unpacked(older_than=1) >= 1, True)
            check("and is really gone", os.path.isdir(stale), False)
            os.environ["DOLBY_LIBERATOR_HOME"] = home
            check("the old home variable is still honoured",
                  state.data_root(), home)
        finally:
            for k, v in old_env.items():
                os.environ.pop(k, None)
                if v is not None:
                    os.environ[k] = v
    finally:
        shutil.rmtree(home, ignore_errors=True)

    # The executable, its logs and the backups go in one place: beside the
    # program, not in a folder of its own beside it.
    beside = tempfile.mkdtemp(prefix="liberace-test-")
    try:
        real_dir, real_cache = state.program_dir, state._backups
        state.program_dir = lambda: beside
        state._backups = None
        try:
            check("a backup is kept beside the program, not under it",
                  state.backups_dir(), beside)
            check("and so is a debug log",
                  os.path.dirname(state.logfile_path("x")), beside)
            # The one file here that cannot be fetched again. Older versions
            # put it in a folder beside the program and under an older
            # product name, and a unit whose state file is gone must not be
            # read afresh and have that read called "original".
            check("with no copy anywhere, nothing is claimed",
                  state.existing_backup("K0000009"), None)
            theirs = os.path.join(beside, "%s-backups" % state.WAS_CALLED[0])
            os.makedirs(theirs)
            old = os.path.join(theirs, "K0000009-original.bin")
            with open(old, "wb") as f:
                f.write(b"stock")
            check("one taken under the old name is still found",
                  state.existing_backup("K0000009"), old)
            now = os.path.join(beside, "K0000009-original.bin")
            with open(now, "wb") as f:
                f.write(b"stock")
            check("and the one beside the program wins once it exists",
                  state.existing_backup("K0000009"), now)
        finally:
            state.program_dir, state._backups = real_dir, real_cache
    finally:
        shutil.rmtree(beside, ignore_errors=True)

    print("")
    if FAILED:
        print("%d FAILED: %s" % (len(FAILED), ", ".join(FAILED)))
        return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
