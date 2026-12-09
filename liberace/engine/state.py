"""Where everything about a unit is kept, and how it survives a restart.

One directory per unit, named after its address, holding the state file, the
patched image, the read-back and its log. A run that stops halfway can be
started again and carries on from the last step that finished.

**The backups go beside the program**, not in a per-user folder, because the one
thing somebody must be able to find afterwards is their own unit's untouched
flash - and "next to the thing I double-clicked" is where people look. If the
program is somewhere unwritable (a read-only share, Program Files, a mounted
image) it falls back to the per-user data folder and says so, rather than
refusing to run.

The debug log goes beside the program for the same reason: it exists to be sent
to somebody, and a file in a per-user application folder is one nobody can find
when they are asked for it.

Everything else - state, working copies, read-backs - stays in the per-user
folder, where it cannot clutter up a downloads directory.
"""
import contextlib
import json
import os
import sys
import tempfile

APP = "dolby-liberace"
BACKUPS = "dolby-liberace-backups"

# What this program has been called before. The name changed after 25 releases,
# and everything it had already written was under the old one: unpack folders
# it is meant to tidy up - 6265 files and 317 MB on the machine it was renamed
# on, which the new name could not see - and the folder holding units' original
# flash, which `restore` reads. Finding files this program wrote itself is not
# a compatibility layer, and this list only grows if the name changes again.
WAS_CALLED = ("dolby-liberator",)
_backups = None


def program_dir():
    """The folder the program itself is in.

    For a one-file build that is where the executable sits, not where PyInstaller
    unpacked it - `sys.executable` is the exe, `sys._MEIPASS` is the temporary
    unpack, and saving a backup into the latter would throw it away on exit.
    """
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def data_root(app=APP):
    for var in ("DOLBY_LIBERACE_HOME", "DOLBY_LIBERATOR_HOME"):
        if os.environ.get(var):
            return os.environ[var]
    if sys.platform.startswith("win"):
        base = os.environ.get("LOCALAPPDATA") or tempfile.gettempdir()
        return os.path.join(base, app)
    base = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    return os.path.join(base, app)


def _writable(d):
    try:
        os.makedirs(d, exist_ok=True)
        probe = os.path.join(d, ".writable")
        with open(probe, "wb") as f:
            f.write(b"x")
        os.unlink(probe)
        return True
    except OSError:
        return False


def backups_dir():
    """Where a unit's untouched flash is kept: beside the program itself.

    Beside it, not in a folder of its own beside it. The executable, its logs
    and the backups all sit in the one place the operator put the program.
    """
    global _backups
    if _backups:
        return _backups
    beside = program_dir()
    if _writable(beside):
        _backups = beside
        return _backups
    fallback = os.path.join(data_root(), "backups")
    os.makedirs(fallback, exist_ok=True)
    from . import log
    log.warn("%s cannot be written to, so backups go to %s instead"
             % (beside, fallback))
    _backups = fallback
    return _backups


def existing_backup(name):
    """A unit's untouched flash already kept here, wherever it was put.

    Its original flash is the one file in this whole tool that cannot be
    fetched again, and earlier versions put it in a folder beside the program
    and under an older product name. Those are still looked in, so a unit
    whose state file has been lost is never read afresh and that read called
    "original" when the unit is no longer stock.
    """
    fname = "%s-original.bin" % name
    here = os.path.join(backups_dir(), fname)
    if os.path.exists(here):
        return here
    older = [BACKUPS] + ["%s-backups" % o for o in WAS_CALLED]
    for folder in older:
        was = os.path.join(program_dir(), folder, fname)
        if os.path.exists(was):
            return was
    was = os.path.join(data_root(), "backups", fname)
    return was if os.path.exists(was) else None


def logfile_path(stamp=None):
    """Where a debug log goes: beside the program, with the backups.

    Same reasoning as `backups_dir` - a log in a per-user application folder is
    one nobody can find when asked for it. Dated, so a second run does not
    overwrite the evidence from the first.
    """
    import time
    name = "dolby-liberace-%s.log" % (stamp or time.strftime("%Y%m%d-%H%M%S"))
    beside = program_dir()
    if _writable(beside):
        return os.path.join(beside, name)
    return os.path.join(data_root(), name)


def sweep_unpacked(older_than=86400):
    """Delete unpack folders left by runs that were killed.

    Only inside our own run folder, and only ones a day old: a run never lasts
    that long, so a copy working right now is never disturbed no matter how many
    are in there. Best effort - this is tidying, and nothing depends on it.
    """
    import shutil
    import time
    cutoff = time.time() - older_than
    gone = 0
    # Under every name this program has had: the ones left by the old name are
    # still ours to clear up, and nothing else will ever look for them.
    roots = []
    for root in [data_root()] + [data_root(old) for old in WAS_CALLED]:
        if root not in roots:      # one root when DOLBY_*_HOME names it
            roots.append(root)
    for root in roots:
        base = os.path.join(root, "run")
        if not os.path.isdir(base):
            continue
        try:
            names = os.listdir(base)
        except OSError:
            continue
        for name in names:
            if not name.startswith("_MEI"):
                continue
            p = os.path.join(base, name)
            try:
                if os.path.getmtime(p) > cutoff:
                    continue
                shutil.rmtree(p, ignore_errors=True)
                if not os.path.exists(p):
                    gone += 1
            except OSError:
                pass
    return gone


class Busy(Exception):
    """Another copy of this program is working on that unit."""


@contextlib.contextmanager
def one_at_a_time(host):
    """Hold a lock on one unit for as long as the block runs.

    `flock` on POSIX, `locking` on Windows: both are held by the kernel against
    the open file, so they go away by themselves when the process does - no pid
    files, nothing stale to clean up after a crash, and it works between two
    unrelated copies of the program.
    """
    d = os.path.join(data_root(), "hubs", str(host).replace(":", "_"))
    os.makedirs(d, exist_ok=True)
    fh = open(os.path.join(d, "running.lock"), "a+b")
    try:
        try:
            _grab(fh)
        except OSError:
            raise Busy("another copy of this program is already working on %s. Wait for "
                       "it to finish, or close it, and try again." % host)
        try:
            yield
        finally:
            _release(fh)
    finally:
        fh.close()


def _grab(fh):
    if os.name == "nt":
        import msvcrt
        msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
    else:
        import fcntl
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)


def _release(fh):
    try:
        if os.name == "nt":
            import msvcrt
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    except OSError:
        pass


class State:
    """Everything learnt about one hub, on disk so a run can be resumed."""

    def __init__(self, root, host):
        self.dir = os.path.join(root, host.replace(":", "_"))
        os.makedirs(self.dir, exist_ok=True)
        self.path = os.path.join(self.dir, "state.json")
        self.d = {"host": host}
        if os.path.exists(self.path):
            try:
                # Explicitly UTF-8 both ways. Without it the encoding is
                # whatever the console's locale happens to be, so a file
                # written on one machine - or by a build with a different
                # locale on the same one - can come back undecodable, and
                # "starting fresh" throws away the pointer to this unit's
                # original flash.
                with open(self.path, encoding="utf-8") as f:
                    self.d.update(json.load(f))
            except (ValueError, OSError) as e:
                from . import log
                log.warn("this unit's state file could not be read (%s), so this "
                         "run starts without what earlier ones learnt" % e)

    def __getitem__(self, k):
        return self.d.get(k)

    def get(self, k, default=None):
        return self.d.get(k, default)

    def set(self, **kw):
        self.d.update(kw)
        self.save()

    def done(self, phase, value=True):
        self.d.setdefault("phases", {})[phase] = value
        self.save()

    def is_done(self, phase):
        return bool(self.d.get("phases", {}).get(phase))

    def save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w", newline="\n", encoding="utf-8") as f:
            json.dump(self.d, f, indent=2, sort_keys=True)
        os.replace(tmp, self.path)

    def file(self, name):
        return os.path.join(self.dir, name)

    def prune_images(self):
        """Throw away this run's working copies of the flash.

        A run reads 16 MB several times over - before and after each write - and
        on a run that went wrong every one of those is worth having. On a run
        that worked, none of them is: the only copy anybody needs afterwards is
        the unit's untouched flash, which is kept beside the program and is not
        in here. So they go only on success, and a handful of units stop costing
        a gigabyte.
        """
        freed = 0
        for name in sorted(os.listdir(self.dir)):
            if not name.endswith(".bin"):
                continue
            p = os.path.join(self.dir, name)
            try:
                n = os.path.getsize(p)
                os.unlink(p)
                freed += n
            except OSError:
                pass
        return freed
