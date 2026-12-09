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
# the enum has changed between builds. Every one of them is *tried* and only a
# read-back decides - `setParameter` answers 0 to a value it then throws away,
# so for every release until now this walk stopped at `DETRC`, logged "turned
# up to DETRC", and left the unit at its default level. Measured on K0008009:
# of these names it accepts only `INFO`; `VERBOSE1` is the loudest it has.
LEVELS = ("DETRC", "TRACE", "DEBUG", "INFO_VERBOSE3", "INFO_VERBOSE1",
          "VERBOSE3", "VERBOSE1", "INFO")

# The parts worth turning up for a unit whose app will not start. WALE is the
# browser, WAE its engine, UI the launcher, Dev the device layer.
NOISY = ("Logging.Level.WALE", "Logging.Level.WAE", "Logging.Level.UI",
         "Logging.Level.Dev", "Logging.Level.Shl")

DEFAULT_PORT = 5514
DEFAULT_SECONDS = 240
# How many ports up from DEFAULT_PORT `_bind` will walk. An address on one of
# them is this tool's, not a fleet's syslog server, which uses 514.
PORT_SPAN = 20


def ours(value, here=None):
    """Is this log address one a run of this tool left behind?

    `_arm` records what the unit had so `close()` can put it back, and it had
    no guard at all: a unit still pointed at an earlier run's listener - which
    is what a run that ended with the channel unreachable leaves - had that
    recorded as its own setting and faithfully restored, so the leftover became
    permanent. Found by a second audit pass on K0008009, which arrived to find
    `Logging.RemoteSyslog.Address` reading `192.168.1.10:5514` with `Enable`
    true before it had written anything.

    `splash.ours` exists for exactly this reason on the app URL. Two signals,
    either one enough: the address is this machine's, or its port is one this
    tool binds. A real deployment's syslog server is on 514 and somewhere else.
    """
    text = str(value or "").strip()
    if not text:
        return False
    host, _, port = text.rpartition(":")
    if here and host and host == here:
        return True
    try:
        return DEFAULT_PORT <= int(port) < DEFAULT_PORT + PORT_SPAN
    except ValueError:
        return False


class Listener(threading.Thread):
    """Every datagram that arrives, in order, with the time it arrived."""

    daemon = True

    def __init__(self, port, bind="0.0.0.0", on_line=None, only=None):
        self.on_line = on_line
        # Who we will listen to. A unit left streaming by an earlier run - or
        # another unit entirely - used to feed this one's log, where
        # `_why_no_agent` counts the lines as this unit's.
        self.only = only
        super().__init__()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # No SO_REUSEADDR. On Windows it lets a second listener bind the same
        # UDP port instead of failing, so the port walk and the "UDP 5514 was
        # busy" warning were dead code and two runs shared one socket - one
        # got the lines, the other got none.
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
            if self.only and peer[0] != self.only:
                continue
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


def _bind(port, tries=20, on_line=None, only=None):
    last = None
    for candidate in range(port, port + tries):
        try:
            return Listener(candidate, on_line=on_line, only=only)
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
        self._armed = False
        self._stop = False
        self._thread = None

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

    def _set_back(self, name, value):
        """Put one setting back and make sure it really went back."""
        want = "" if value is None else value
        try:
            if self.chan is None:
                self.chan = dapi.Session(self.host, timeout=20.0)
            return bool(self.chan.set_and_confirm(name, want))
        except Exception as e:
            log.debug("%s = %r: %s" % (name, want, e))
            return False

    def _arm(self):
        """Tell the unit where to send its log. True once it has taken it."""
        # Checked at every step, not only at the top: `close()` can land while
        # this is inside a 25 second session, and an arming that finishes after
        # the restore has run would leave the unit streaming its log at a
        # listener that is closed, with every level at DETRC and `self.was`
        # holding the values this tool set rather than the unit's own - so
        # nothing would ever put them back.
        if self._stop:
            return False
        try:
            self.chan = dapi.Session(self.host, timeout=25.0)
            was = {}
            for name in (ADDRESS, ENABLE) + NOISY:
                if self.chan.real_name(name) is not None:
                    was[name] = self.chan.value(name)
        except Exception as e:
            log.debug("the unit's logging settings are not readable yet: %s" % e)
            return False
        if self._stop:
            return False
        if ADDRESS not in was:
            log.warn("this firmware does not publish %s, so its log cannot be "
                     "pointed here" % ADDRESS)
            self._stop = True
            return False
        # Only the first arming records what the unit had. A re-arm after a
        # reboot goes through here again, and the values it would read are the
        # ones this run set, or the ones the reboot reset - either way not the
        # unit's own, and `close()` puts back whatever is in here.
        if not self.was:
            # Never what a run of this tool left behind. The unit's own state
            # is then "off", which is what a stock unit has and what putting
            # it back has to mean.
            here = (self.target or "").rsplit(":", 1)[0]
            if ours(was.get(ADDRESS), here):
                log.info("this unit is still streaming its log to %r, which an "
                         "earlier run left behind - putting it back to off "
                         "rather than to that" % was[ADDRESS])
                was[ADDRESS] = ""
                if ENABLE in was:
                    was[ENABLE] = False
            self.was = was
        raised = []
        for name in NOISY:
            if name not in self.was:
                continue
            for level in LEVELS:
                if self.chan.set_and_confirm(name, level):
                    log.debug("%s turned up to %s (was %r)"
                              % (name, level, self.was[name]))
                    raised.append(level)
                    break
            else:
                log.debug("%s would take none of %s" % (name, ", ".join(LEVELS)))
        if self.loud and not self._armed:
            if raised:
                log.info("the unit's log levels are up to %s"
                         % ", ".join(sorted(set(raised))))
            else:
                log.info("this unit would not take any of the louder log "
                         "levels, so its log comes at whatever it was set to")
        if self._stop:
            return False
        if not self.chan.set_and_confirm(ADDRESS, self.target):
            log.debug("the unit would not take %s as its log address yet"
                      % self.target)
            return False
        if not self.chan.set_and_confirm(ENABLE, True):
            log.debug("the unit took the log address and not the enable")
        self._armed = True
        if self.loud:
            log.ok("the unit's own log is coming to %s and goes into this run's "
                   "log; UDP %d has to be open here, the same way tcp/8399 is"
                   % (self.target, self.listener.port))
        return True

    def rearm(self):
        """Put the levels and the address back, because a reboot took them.

        Measured on K0005169: a run turned WALE, WAE, UI, Dev and Shl up to
        DETRC, restarted the unit, and every module announced INFO again when
        it came back - so the 400 s that run spent waiting for an agent that
        never arrived were spent with the one witness to why turned off.
        """
        if self._stop or self.listener is None or not self.target:
            return False
        if self.chan is not None:
            self.chan.close()
            self.chan = None
        # Not inline. This is called the instant tcp/22 answers, and
        # core_services - which serves this channel - comes up minutes behind
        # dropbear: measured on K0005169 on 2026-12-09, `back after 119s` and
        # the first of these writes carry the same timestamp, and all 32 of
        # them were refused in a row because the channel was not listening
        # yet. Trying once at the worst possible moment and never again is why
        # the second half of that run had its one witness turned off.
        #
        # So it goes back to the same waiting thread the first arming uses,
        # which keeps asking until the channel answers.
        self._armed = False
        if self._thread is not None and self._thread.is_alive():
            return False
        self._thread = threading.Thread(target=self._keep_trying, daemon=True)
        self._thread.start()
        log.debug("the unit's log settings will be put back as soon as its "
                  "control channel answers again")
        return True

    def _keep_trying(self):
        """core_services comes up late; ask again until it is there.

        Measured on a unit 15 minutes after a factory reset: tcp/22 and the
        CLI answering, tcp/12345 still refusing. Asking once, at the start of
        a run, is asking at the worst possible moment.
        """
        said = False
        while not self._stop and not self._armed:
            if self._arm():
                return
            if not said and self.loud and not self._stop:
                said = True
                log.info("the unit's control channel is not up yet, so its log "
                         "cannot be redirected - still trying, and the log "
                         "will start as soon as it answers")
            for _ in range(20):
                if self._stop:
                    return
                time.sleep(1.0)

    def __enter__(self):
        try:
            self.listener = _bind(self.port, on_line=self.on_line,
                                  only=self.host)
        except OSError as e:
            log.warn("could not listen for the unit's log: %s" % e)
            return self
        if self.listener.port != self.port:
            # Everything that tells somebody to open a port names the default
            # one, so a run that quietly moved to the next free port would be
            # a run whose log never arrives through a firewall rule that was
            # written correctly.
            log.warn("UDP %d was busy, so the unit's log is coming to UDP %d "
                     "instead - that is the port to allow in, not %d"
                     % (self.port, self.listener.port, self.port))
        try:
            here = control.local_ip(self.host)
        except OSError as e:
            # Nothing this does is allowed to end a run, and asking the
            # routing table for our own address is no exception: an
            # unresolvable name or a unit on an unreachable network used to
            # raise straight out of here, out of the `with` that wraps the
            # whole unlock.
            log.warn("could not work out which of this machine's addresses the "
                     "unit would answer, so its log cannot be pointed here: %s" % e)
            self.listener.close()
            self.listener = None
            return self
        self.target = "%s:%d" % (here, self.listener.port)
        self.listener.start()
        if not self._arm():
            self._thread = threading.Thread(target=self._keep_trying, daemon=True)
            self._thread.start()
        return self

    def close(self):
        self._stop = True
        # Joined, not just flagged. Everything below restores settings, and a
        # re-arm still running would set them again afterwards with nobody
        # left to undo it.
        t = self._thread
        if t is not None and t.is_alive():
            t.join(timeout=30)
            if t.is_alive():
                log.debug("the unit's log settings thread is still going; "
                          "carrying on without it")
        self._thread = None
        if self.listener is not None:
            self.listener.close()
            self.listener = None
        # Nine settings, each through a session that reopens and retries once
        # on failure - minutes of 20-second timeouts on a unit that has gone.
        # A run that ends by restarting the unit into a USB installer is
        # exactly that case, and it is the last thing before the banner.
        if self.was and not dapi.reachable(self.host, timeout=3.0):
            # A reboot resets the LEVELS and not the address: that one is
            # written to /usr/dolby/data/syslog_server and survives - measured
            # by a second audit pass, which caught 300 lines of a unit's boot
            # log arriving here from a run that had ended long before. So this
            # says what is really left rather than waving it away, and the
            # next run that points a log at this unit puts it back, because
            # `ours` keeps it from mistaking the leftover for the unit's own.
            log.warn("the unit's control channel has gone, so it is left "
                     "streaming its log to %s with its levels turned up. A "
                     "reboot resets the levels; the address it does not. Any "
                     "later run with --syslog puts both back." % self.target)
            self.was = {}
        # `Enable` first, then `Address`: turning it off before the address
        # changes means a lost write leaves the unit quiet rather than
        # streaming somewhere. And every one is confirmed, because a write
        # down a socket that has gone used to report success (B7).
        left = []
        for name in (ENABLE, ADDRESS):
            if name in self.was:
                value = self.was.pop(name)
                if not self._set_back(name, value):
                    left.append(name)
        for name, value in list(self.was.items()):
            if not self._set_back(name, value):
                left.append(name)
        self.was = {}
        if left:
            log.warn("this unit would not take back %s, so it is left as this "
                     "run set it" % ", ".join(sorted(left)))
        if self.chan is not None:
            self.chan.close()
            self.chan = None

    def __exit__(self, *exc):
        got = len(self.lines)
        armed = self._armed
        self.close()
        if self.loud:
            if not armed and not got:
                log.warn("the unit's control channel never came up, so its log "
                         "was never redirected here and none of it is in this "
                         "file")
            elif got:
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
