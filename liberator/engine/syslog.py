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

    def __init__(self, port, bind="0.0.0.0", on_line=None):
        self.on_line = on_line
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
                if self.on_line:
                    try:
                        self.on_line(text)
                    except Exception:
                        pass

    def close(self):
        self.stop = True
        try:
            self.sock.close()
        except OSError:
            pass


def _bind(port, tries=20, on_line=None):
    last = None
    for candidate in range(port, port + tries):
        try:
            return Listener(candidate, on_line=on_line)
        except OSError as e:
            last = e
    raise OSError("no free UDP port in %d..%d (%s)" % (port, port + tries - 1, last))


class Capture:
    """The unit's log pointed here for as long as this is open.

    A context manager so a run can wrap itself in it: whatever happens, the
    five settings it changes go back. Nothing it does is allowed to end a run -
    a unit that will not stream its log is a unit without a log, not a failure.
    """

    def __init__(self, host, port=DEFAULT_PORT, on_line=None, loud=True):
        self.host = host
        self.port = port
        self.on_line = on_line if on_line is not None else self._to_log
        self.loud = loud
        self.listener = None
        self.was = {}
        self.target = None
        self.chan = None

    @staticmethod
    def _to_log(text):
        log.debug("hub: %s" % text[:500])

    @property
    def lines(self):
        return list(self.listener.lines) if self.listener else []

    def _put(self, name, value):
        try:
            if self.chan is None:
                self.chan = dapi.Session(self.host, timeout=20.0)
            self.chan.set_value(name, value)
            return True
        except Exception as e:
            log.debug("%s = %r: %s" % (name, value, e))
            return False

    def __enter__(self):
        try:
            self.listener = _bind(self.port, on_line=self.on_line)
        except OSError as e:
            log.warn("could not listen for the unit's log: %s" % e)
            return self
        self.target = "%s:%d" % (control.local_ip(self.host), self.listener.port)
        try:
            self.chan = dapi.Session(self.host, timeout=25.0)
            for name in (ADDRESS, ENABLE) + NOISY:
                if self.chan.real_name(name) is not None:
                    self.was[name] = self.chan.value(name)
        except Exception as e:
            log.warn("could not read the unit's logging settings: %s" % e)
        if ADDRESS not in self.was:
            log.warn("this firmware does not publish %s, so its log cannot be "
                     "pointed here" % ADDRESS)
            self.listener.close()
            self.listener = None
            return self
        self.listener.start()
        for name in NOISY:
            if name not in self.was:
                continue
            for level in LEVELS:
                if self._put(name, level):
                    log.debug("%s turned up to %s (was %r)"
                              % (name, level, self.was[name]))
                    break
        if not self._put(ADDRESS, self.target):
            log.warn("the unit would not take %s as its log address" % self.target)
            self.close()
            return self
        self._put(ENABLE, True)
        if self.loud:
            log.ok("the unit's own log is coming to %s and goes into this run's "
                   "log; UDP %d has to be open here, the same way tcp/8399 is"
                   % (self.target, self.listener.port))
        return self

    def close(self):
        if self.listener is not None:
            self.listener.close()
            self.listener = None
        for name, value in self.was.items():
            self._put(name, "" if value is None else value)
        self.was = {}
        if self.chan is not None:
            self.chan.close()
            self.chan = None

    def __exit__(self, *exc):
        got = len(self.lines)
        self.close()
        if self.loud:
            if got:
                log.ok("the unit sent %d lines of its own log, all of them in "
                       "this run's log" % got)
            elif self.target:
                log.warn("the unit never sent a line of its log. Either UDP %s "
                         "is blocked here or this firmware ignores the setting."
                         % self.target.rsplit(":", 1)[-1])
        return False


def kick_app(host):
    """Restart the unit's app, so whatever goes wrong goes wrong while we watch.

    One restart, not two. Measured on a healthy unit: a second restart on the
    heels of the first finds the outgoing browser still holding tcp/9222 and
    logs `bind() returned an error ... Address already in use` then `Cannot
    start http server for devtools` - so the browser that comes up has no
    debugging port at all, which is the one thing this tool cannot do without.

    And nothing is restarted if the browser already has a page: there is
    nothing to learn from breaking a working one.
    """
    if control.has_page(host):
        log.debug("the browser already has a page; not restarting it")
        return
    try:
        with dapi.Dapi(host, timeout=15.0) as d:
            d.call("appManager", "restartWale")
    except Exception as e:
        log.debug("appManager.restartWale: %s" % e)
