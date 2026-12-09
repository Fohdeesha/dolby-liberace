"""Console output and the debug log.

One worker thread per hub, so the current hub is held thread-local and every
message is tagged and routed without the calling code having to know about it.
``bind()`` is what a worker calls once when it starts; everything written after
that goes to the console, to that hub's own log, and to the combined log.

The debug log is deliberately unredacted - it carries the hub's CLI password and
its derived power user key, because a log with holes in it cannot be used to
work out what went wrong. Both ``open_log`` and the GUI's save dialog say so in
one line, so nobody pastes one into a public issue without knowing.
"""
import os
import sys
import threading
import time

VERBOSE = False
_T0 = time.time()
_local = threading.local()
_lock = threading.Lock()
_combined = None

C_RESET = "\033[0m"
C_DIM = "\033[2m"
C_OK = "\033[32m"
C_WARN = "\033[33m"
C_ERR = "\033[31m"
C_STEP = "\033[36m"

HEADER = (
    "dolby-liberace debug log. It is complete on purpose, which means it contains this\n"
    "unit's CLI password and its derived power user key. Treat it as a secret.\n"
)

_listeners = []


def _make_streams_safe():
    """Stop the console's encoding from being able to end a run.

    The hub's output is decoded with errors="replace", so it can contain U+FFFD,
    and a cp1252 console cannot encode that. Replacing what cannot be encoded is
    always better than raising: a mangled character in a progress line costs
    nothing, an exception between a write and its verify costs a lot.
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError, OSError):
            pass


_make_streams_safe()


def add_listener(fn):
    """Call fn(host, text) for every message. The GUI uses this."""
    with _lock:
        _listeners.append(fn)


def _colour():
    return sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def open_log(path):
    """Open a log file and write the header. Returns the handle."""
    d = os.path.dirname(os.path.abspath(path))
    if d:
        os.makedirs(d, exist_ok=True)
    fh = open(path, "a", encoding="utf-8", newline="\n")
    fh.write("\n%s %s\n%s\n" % ("=" * 20, time.strftime("%Y-%m-%d %H:%M:%S"), HEADER))
    fh.flush()
    return fh


def set_combined(fh):
    global _combined
    _combined = fh


def bind(host, fh=None):
    _local.host = host
    _local.fh = fh


def unbind():
    _local.host = None
    _local.fh = None


def host():
    return getattr(_local, "host", None)


def _emit(prefix, msg, col=""):
    tag = host()
    stamp = "%6.1fs" % (time.time() - _T0)
    body = prefix + msg
    plain = "%s %s%s\n" % (stamp, ("[%s] " % tag) if tag else "", body)
    with _lock:
        try:
            if _colour() and col:
                sys.stdout.write("%s%s%s %s%s%s%s\n"
                                 % (C_DIM, stamp, C_RESET, ("[%s] " % tag) if tag else "",
                                    col, body, C_RESET))
            else:
                sys.stdout.write(plain)
            sys.stdout.flush()
        except UnicodeEncodeError:
            # a stream that could not be reconfigured; drop to plain ASCII
            # rather than let a progress message end the run
            try:
                sys.stdout.write(plain.encode("ascii", "replace").decode("ascii"))
                sys.stdout.flush()
            except Exception:
                pass
        except (OSError, ValueError):
            pass
        # De-duplicated: the window binds its own log file per thread AND sets
        # the same handle as the combined one, so every line was written to it
        # twice whenever the debug box was ticked.
        seen = []
        for fh in (getattr(_local, "fh", None), _combined):
            if fh is not None and not any(fh is o for o in seen):
                seen.append(fh)
                try:
                    fh.write(plain)
                    fh.flush()
                except (OSError, ValueError):
                    pass
        for fn in _listeners:
            try:
                fn(tag, body)
            except Exception:
                pass


def step(msg):
    _emit("", "== " + msg, C_STEP)


def info(msg):
    _emit("   ", msg)


def ok(msg):
    _emit("   ", "OK  " + msg, C_OK)


def warn(msg):
    _emit("   ", "!!  " + msg, C_WARN)


def fail(msg):
    _emit("   ", "XX  " + msg, C_ERR)


def banner(*lines):
    """An end nobody can miss, in the terminal, the log and the window.

    The last thing a finished run said was a note about where the backup
    had been put, which reads like the middle of something. Each line goes
    through the same emit as everything else, so it reaches the log file
    and the window pane in order with the rest.
    """
    width = max(len(s) for s in lines) + 2
    _emit("", "=" * width, C_OK)
    for s in lines:
        _emit("", " " + s, C_OK)
    _emit("", "=" * width, C_OK)


def debug(msg):
    if VERBOSE:
        _emit("   ", "..  " + msg, C_DIM)


def die(msg, code=1):
    fail(msg)
    sys.exit(code)


def human(n):
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return "%.1f %s" % (n, unit) if unit != "B" else "%d B" % n
        n /= 1024.0
