"""Have the unit stream its own log to this machine, and read it live.

The one thing missing on a unit where nothing works is the unit's own account
of why. It has one, and it will send it to anybody who asks: `core_services`'
`configureRemoteLogging` writes `Logging.RemoteSyslog.Address` into
`/usr/dolby/data/syslog_server` and restarts syslog, and the init script turns
that into busybox syslogd's `-R`.

Two things about that file make this work from an ordinary user account:

  * the address is sanitised with `tr -cd '[[:alnum:]:_\\-\\.]'` - so no shell
    injection, deliberately, but **the colon survives**;
  * busybox syslogd's `-R` takes `HOST:PORT`.

So the log can be pointed at a high port and nothing needs root here. Port 514
would, on every system this runs on.

What arrives is everything `gui` and `wal-e` write - they log through
`openlog`/`syslog`, so lines like "AppWindow createBrowser...", "Failed to load
URL", "Rendering Process has terminated" and whatever lies behind
`Device.App.Status FAIL_INTERNAL` all come through.

Nothing here writes to the flash. It changes four settings and puts them back.
"""
import os
import socket
import threading
import time

from . import control, dapi, log, state

ADDRESS = "Logging.RemoteSyslog.Address"
ENABLE = "Logging.RemoteSyslog.Enable"

# Loudest first: the hub takes whichever of these its own firmware knows, and
# the enum has changed between builds.
LEVELS = ("DETRC", "TRACE", "DEBUG", "INFO_VERBOSE3", "INFO_VERBOSE1", "INFO")

# The parts worth turning up for a unit whose app will not start. WALE is the
# browser, WAE its engine, UI the launcher, Dev the device layer.
NOISY = ("Logging.Level.WALE", "Logging.Level.WAE", "Logging.Level.UI",
         "Logging.Level.Dev", "Logging.Level.Shl")

DEFAULT_PORT = 5514
DEFAULT_SECONDS = 240


class Listener(threading.Thread):
    """Every datagram that arrives, in order, with the time it arrived."""

    daemon = True

    def __init__(self, port, bind="0.0.0.0"):
        super().__init__()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((bind, port))
        self.sock.settimeout(1.0)
        self.port = self.sock.getsockname()[1]
        self.lines = []
        self.started = time.time()
        self.stop = False

    def run(self):
        while not self.stop:
            try:
                data, peer = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            for raw in data.decode("utf-8", "replace").splitlines():
                text = raw.strip()
                if not text:
                    continue
                self.lines.append((time.time() - self.started, peer[0], text))
                log.info("  %s" % text[:400])

    def close(self):
        self.stop = True
        try:
            self.sock.close()
        except OSError:
            pass


def _bind(port, tries=20):
    last = None
    for candidate in range(port, port + tries):
        try:
            return Listener(candidate)
        except OSError as e:
            last = e
    raise OSError("no free UDP port in %d..%d (%s)" % (port, port + tries - 1, last))


def run(host, seconds=DEFAULT_SECONDS, port=DEFAULT_PORT, dest=None, kick=True):
    """Point the unit's syslog here, listen, then put everything back."""
    listener = _bind(port)
    where = control.local_ip(host)
    target = "%s:%d" % (where, listener.port)
    was = {}

    try:
        with dapi.Dapi(host, timeout=25.0) as d:
            for name in (ADDRESS, ENABLE) + NOISY:
                real = d.real_name(name)
                if real is None:
                    log.debug("this firmware has no %s" % name)
                    continue
                was[name] = d.value(name)
        if ADDRESS not in was:
            log.fail("this firmware does not publish %s, so its log cannot be "
                     "pointed anywhere" % ADDRESS)
            return None
    except Exception as e:
        log.fail("could not read the unit's logging settings: %s" % e)
        return None

    log.ok("listening for the unit's own log on %s" % target)
    listener.start()

    def put(name, value):
        try:
            with dapi.Dapi(host, timeout=20.0) as d:
                d.set_value(name, value)
            return True
        except Exception as e:
            log.debug("%s = %r: %s" % (name, value, e))
            return False

    for name in NOISY:
        if name not in was:
            continue
        for level in LEVELS:
            if put(name, level):
                log.info("%s turned up to %s (was %r)" % (name, level, was[name]))
                break

    if not put(ADDRESS, target):
        log.fail("the unit would not take %s" % target)
        listener.close()
        return None
    put(ENABLE, True)
    log.ok("the unit's syslog now points here; it restarts its logger, which "
           "takes a few seconds")

    if kick:
        time.sleep(8.0)
        log.info("restarting its app, so whatever goes wrong goes wrong while "
                 "we are watching")
        for method in ("restartWale", "startWale"):
            try:
                with dapi.Dapi(host, timeout=15.0) as d:
                    d.call("appManager", method)
            except Exception as e:
                log.debug("appManager.%s: %s" % (method, e))

    end = time.time() + seconds
    said = time.time()
    try:
        while time.time() < end:
            time.sleep(1.0)
            if time.time() - said >= 30:
                said = time.time()
                log.info("%d lines so far, %ds left"
                         % (len(listener.lines), int(end - time.time())))
    except KeyboardInterrupt:
        log.info("stopping early, as asked")

    listener.close()
    for name, value in was.items():
        put(name, "" if value is None else value)
    log.info("put the unit's logging settings back")

    dest = dest or os.path.join(
        state.program_dir() if state._writable(state.program_dir())
        else state.data_root(),
        "dolby-liberator-syslog-%s.txt" % time.strftime("%Y%m%d-%H%M%S"))
    with open(dest, "w", encoding="utf-8", newline="\n") as f:
        f.write("the unit's own log, %s, from %s\n"
                % (time.strftime("%Y-%m-%d %H:%M:%S"), host))
        f.write("nothing was written to the unit; its logging settings are back "
                "as they were\n\n")
        for at, peer, text in listener.lines:
            f.write("%7.1fs %s %s\n" % (at, peer, text))
    if not listener.lines:
        log.warn("not one line arrived. Either the unit cannot reach this "
                 "machine on UDP %d, or this firmware ignores the setting."
                 % listener.port)
        log.info("UDP %d has to be open inbound here, the same way tcp/8399 is."
                 % listener.port)
    else:
        log.ok("%d lines, written to %s" % (len(listener.lines), dest))
    return dest
