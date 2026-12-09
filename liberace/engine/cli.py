"""Drive the hub's CLI (epsh) over SSH, on Windows as well as Linux.

The stock image lets `admin` in over SSH with no credentials (/etc/shadow holds
`admin::` and dropbear runs with -B), so the only secret is epsh's own
``Enter password:`` prompt, which is the parameter
``Authentication.Local.Admin``.

epsh echoes typed characters one at a time, refuses inline commands and has no
sftp subsystem, so the interactive prompt is the whole channel and every read
has to synchronise on the ``DolbyCli>`` prompt.

This is the pty version rewritten onto paramiko, which is what makes the tool
run on Windows. Three things that were awkward become ordinary:

  * the 4000-column terminal that stops epsh's echo wrapping and losing the
    reader its sync was a TIOCSWINSZ ioctl on a forked pty; paramiko takes the
    width as an argument to ``get_pty``;
  * no external ``ssh`` binary is needed, so there is nothing to find on the
    user's machine and no command line to get right;
  * ``auth_none`` says plainly what the old ``PreferredAuthentications=none``
    was asking for.

Measured against the unit from Windows on 2026-12-04: dropbear 2016.74,
``auth_none("admin")`` accepted, prompt reached. Its only host key algorithm is
ssh-rsa, which current paramiko has dropped - see ``sshcompat``.
"""
import atexit
import os
import random
import re
import socket
import time

import paramiko

from . import log, sshcompat

TERM_COLS = 4000
TERM_ROWS = 50

PROMPT = "DolbyCli>"
# What the hub's shell says when `core_services` - which serves epsh - is not
# answering it. It drops to a shell of its own with one useful command in it:
#
#     Shell server not available. Running in local mode.
#     Dolby> help
#     help         Display this text.
#     ?            Synonym for `help'.
#     reboot       Reboot the device.
#     quit         Exit shell.
#
# Measured on K0008009 on 2026-12-09, on a unit whose core_services had been
# restarted and come back unable to serve anything: no password prompt, no
# epsh, `rebootDevice` over the control channel accepted and ignored - and
# this shell sitting there offering the one thing that mends all of it.
LOCAL_MODE = "Shell server not available"
LOCAL_PROMPT = "Dolby>"
# Any menu's prompt: a short word ending in '>' on its own at the end. The hub
# has more than one - `cli-config` opens `cli-config>` - and a unit left in one
# used to fail the run with a message about passwords.
PROMPT_RE = re.compile(r"(?:\A|\n)[ \t]*([A-Za-z][\w .'\-]{0,40})>[ \t\r]*\Z")
PW_PROMPT = "Enter password:"
TOO_MANY = "Too many connections!"

# How to factory reset a unit, in the one wording that works. Holding the key
# down mostly does not: the loader polls the keyboard once, at a moment nothing
# on screen marks.
TAP_R = ("tap R over and over while it powers up, with a USB keyboard - "
         "holding the key down usually misses the one moment the loader reads it")

# the factory password; a provisioned unit has whatever its fleet set instead
DEFAULT_PASSWORDS = ("1739",)

ANSI = re.compile(r"\x1b\[[0-9;?]*[a-zA-Z]|\x1b[()][B0]|\x1b[=>]|\x0f|\x0e")

_shim_installed = False


def _shim():
    global _shim_installed
    if not _shim_installed:
        if sshcompat.install():
            log.debug("added ssh-rsa host key support to paramiko %s" % paramiko.__version__)
        _shim_installed = True


def quote_arg(s):
    """Quote one CLI argument.

    epsh takes a double-quoted argument and keeps spaces, `;`, `>`, `$`, `{}`
    and `|` inside it. It has no single-quote form, and a bare inner double
    quote ends the argument ("Syntax error next to '$@'"), but a backslash
    before one is stored as a literal quote. That is what lets the payload say
    `"$@"`.
    """
    return '"%s"' % s.replace('"', '\\"')


def at_prompt(text):
    """The prompt this text ends at, or None.

    Used instead of comparing against one hard-coded string, because the hub
    has several menus and a newer one may name them differently.
    """
    if not text:
        return None
    m = PROMPT_RE.search(text.rstrip("\r\n \t") + "")
    if m:
        return m.group(1) + ">"
    tail = text.rstrip()
    return PROMPT if tail.endswith(PROMPT) else None


class CliError(Exception):
    pass


class WrongPassword(CliError):
    pass


class NoPrompt(CliError):
    """Authenticated, but the CLI never came up.

    epsh holds a session for about three minutes after a disconnect and caps how
    many may exist at once, and every further attempt adds another one, so
    retrying hard makes this worse rather than better.
    """


class LocalMode(NoPrompt):
    """The unit's shell server is not running, so epsh is not there at all.

    Nothing about this gets better by trying again: there is no password
    prompt to reach and no session slot to wait for. The unit has to be
    restarted, and its own local shell will do that.
    """


class TooManyConnections(NoPrompt):
    """The hub said so in as many words: 'Too many connections! Sorry.'

    Every attempt takes a slot of its own, so the only thing that helps is to
    stop connecting for a few minutes.
    """


class Session:
    """One logged-in CLI session. Use as a context manager."""

    def __init__(self, host, password, user="admin", attempts=4, port=22,
                 backoff=None):
        self.host = host
        self.port = port
        self.password = password
        self.user = user
        self.attempts = attempts
        # a caller that can restart the unit by itself does not want to sit out
        # the hold: see BACKOFF
        self.backoff = tuple(backoff) if backoff else self.BACKOFF
        self.transport = None
        self.ch = None
        self.transcript = []
        # whichever menu this hub actually shows
        self.prompt = PROMPT
        self._desynced = False
        self.on_close = None

    # ---- plumbing -------------------------------------------------------
    def _spawn(self):
        """Open the ssh channel, as a CliError when it will not open.

        A refused or slow tcp/22 at the moment of login used to come out as
        `ConnectionRefusedError` or `SSHException`, which nothing on the way
        up is watching for - so it skipped the whole restart-and-retry ladder
        and ended the run.
        """
        try:
            return self._spawn_once()
        except (OSError, EOFError, paramiko.SSHException) as e:
            raise CliError("could not open a shell on %s:%d (%s: %s)"
                           % (self.host, self.port, e.__class__.__name__, e))

    def _spawn_once(self):
        _shim()
        sock = socket.create_connection((self.host, self.port), timeout=20)
        t = paramiko.Transport(sock)
        t.set_keepalive(0)
        try:
            t.start_client(timeout=25)
            try:
                t.auth_none(self.user)
            except paramiko.BadAuthenticationType as e:
                log.debug("auth_none refused, server offers %s" % (e.allowed_types,))
                t.auth_password(self.user, "")
            ch = t.open_session(timeout=25)
            ch.get_pty(term="vt100", width=TERM_COLS, height=TERM_ROWS)
            ch.invoke_shell()
            ch.settimeout(0.25)
        except Exception:
            t.close()
            raise
        self.transport, self.ch = t, ch

    def _read_until(self, marker=None, quiet=6.0, total=120.0, contains=None,
                    any_prompt=False):
        """Read until something says to stop.

        `contains` stops as soon as the text holds it anywhere; `marker` only
        when the text ends with it. `quiet` of None waits the full `total`
        however long the hub pauses, which matters because it pauses a lot:
        measured on 2026-12-04 the echo of one 39-character command arrived as
        8 bytes, an 8-second gap, 23 bytes, and another gap.
        """
        out = []
        last = start = time.time()
        while True:
            if time.time() - start > total:
                break
            try:
                chunk = self.ch.recv(65536)
            except socket.timeout:
                if quiet is not None and time.time() - last > quiet:
                    break
                continue
            except (OSError, EOFError, paramiko.SSHException):
                break
            if not chunk:
                break
            out.append(chunk.decode("utf-8", "replace"))
            last = time.time()
            joined = "".join(out)
            if contains and contains in joined:
                break
            if marker and joined.rstrip().endswith(marker):
                break
            if any_prompt and at_prompt(joined):
                break
        text = "".join(out)
        self.transcript.append(text)
        return text

    def _send(self, line):
        """Send one line, turning a dead transport into a CliError.

        paramiko raises socket.error("Socket is closed") when the hub has
        dropped the channel, which is an OSError and would otherwise sail
        past every handler built for session trouble.
        """
        if self.ch is None:
            raise CliError("the session is closed")
        try:
            self.ch.sendall((line + "\n").encode())
        except (OSError, EOFError, paramiko.SSHException) as e:
            self._close_channel()
            raise CliError("the session closed while sending %r (%s)"
                           % (line[:40], e))

    def _close_channel(self):
        if self.ch is not None:
            try:
                self.ch.close()
            except Exception:
                pass
            self.ch = None
        if self.transport is not None:
            try:
                self.transport.close()
            except Exception:
                pass
            self.transport = None

    # ---- lifecycle ------------------------------------------------------
    # each attempt that authenticates and then fails has itself taken a session
    # slot, so the waits get longer rather than staying flat
    # "Authenticated, but no prompt" means the hub's few shell slots are all
    # held, and every attempt takes one of its own - so a wait shorter than the
    # hold just adds sessions faster than they expire and the pool never drains.
    # Measured on 2026-12-05: waits of 45, 70 and 110 seconds failed three times
    # in a row on a hub that had had a few sessions. These are all longer than
    # the roughly three minutes epsh holds one for, which is the point.
    BACKOFF = (195, 210, 240)

    # A wedged session - prompt shown, nothing ever read - has two causes with
    # very different cures. Straight after a session closes it is transient and
    # a few seconds clears it. When the hub's session table is full of sessions
    # that have not expired yet, nothing clears it but time: epsh holds each one
    # for about three minutes, and a wedged session cannot be told
    # `auth expireAll` because it is not reading. So the waits climb to cover
    # that three minutes rather than staying short and failing the run.
    WEDGE_BACKOFF = (8, 20, 45, 90, 150)

    def _settle(self, attempts=4, each=8.0):
        """Prove the hub has started reading before any real command is sent.

        epsh prints its prompt before it starts reading, and a command sent into
        that gap is lost outright - not delayed, lost. Measured on 2026-12-04:
        sent the instant the prompt appeared, one command produced **no reply at
        all in 60 seconds** with no further input, and the hub answered it only
        once something else was written. That is what made a session look slow
        when it was really one reply behind, every later read collecting the
        previous command's output.

        Waiting a fixed two seconds fixed it in one test and not in the next, so
        this asks instead: send a harmless nonsense parameter and see whether
        the syntax error comes back. A lost probe costs nothing and is simply
        sent again; a probe that answers proves the hub is reading. Only
        read-only probes are ever retried this way - a command that changes
        something is sent exactly once.

        Every probe is accounted for before this returns. A unit slow enough
        to miss the window answers the first probe while the second is being
        sent, and an answer left in flight is read as the next command's
        output - which is what turned a slow unit's whole session to nonsense
        (`system netstat -> h5bcb32`, K0005169, 2026-12-08). So a late answer
        to any probe counts as the hub reading, and the last probe sent is
        then waited for however long it takes.
        """
        seen = ""
        sent = []

        def answered(n):
            return ("Syntax error next to '%s'" % n) in seen

        for i in range(1, attempts + 1):
            nonce = "dvh%06x" % random.randrange(1 << 24)
            sent.append(nonce)
            self._send("show configuration %s" % nonce)
            seen += self._read_until(
                contains="Syntax error next to '%s'" % nonce, quiet=None,
                total=each)
            if not any(answered(n) for n in sent):
                continue
            # It is reading. Clear whatever is still on its way, so the next
            # command's reader starts on an empty channel.
            while not answered(sent[-1]):
                more = self._read_until(
                    contains="Syntax error next to '%s'" % sent[-1],
                    quiet=None, total=each * attempts)
                if not more:
                    break
                seen += more
            self._read_until(quiet=0.6, total=5)
            if i > 1:
                log.debug("the CLI needed %d probes before it started reading" % i)
            return True
        raise NoPrompt(
            "the hub showed its CLI prompt but never started reading: %d probes over "
            "%.0f seconds all went unanswered. Power-cycling it clears this."
            % (attempts, attempts * each))

    def open(self):
        # How the attempts failed, so the message at the end describes the
        # symptom that was actually seen. "The hub took the password and would
        # not show its shell prompt" was printed about a hub that never asked
        # for the password at all - a different fault with a different cure.
        no_password = 0
        for attempt in range(1, self.attempts + 1):
            self._spawn()
            pre = self._read_until(marker=PW_PROMPT, quiet=6.0, total=45)
            if LOCAL_MODE in pre:
                # Said in as many words by the unit. Retrying is 645 s spent
                # on a shell that is not there.
                self._close_channel()
                raise LocalMode(
                    "this unit's shell server is not running: its CLI answered "
                    "%r and dropped to a local shell with nothing in it but "
                    "`reboot`. epsh is served by core_services, so nothing "
                    "needing a shell can work until the unit is restarted - "
                    "which that local shell can do."
                    % pre.strip().splitlines()[0][:80])
            if "assword" not in pre:
                self._close_channel()
                no_password += 1
                log.debug("attempt %d: no password prompt" % attempt)
                if attempt < self.attempts:
                    time.sleep(20)
                continue
            self._send(self.password)
            # a loaded hub echoes the password a character at a time and can take
            # minutes over it, so this window is generous on purpose
            banner = self._read_until(marker=PROMPT, quiet=25.0, total=240,
                                      any_prompt=True)
            if "Wrong password" in banner or "wrong password" in banner:
                self._close_channel()
                raise WrongPassword("the hub refused the CLI password")
            found = at_prompt(banner)
            if found:
                self.prompt = found
                if found != PROMPT:
                    # somebody left this unit inside a menu, or this firmware
                    # names its shell something else. `exit` leaves a submenu;
                    # only the top-level one ends the session.
                    log.info("this hub's shell is at %r, not %r - stepping out of "
                             "it" % (found, PROMPT))
                    self._send("exit")
                    back = self._read_until(quiet=4.0, total=25, any_prompt=True)
                    self.prompt = at_prompt(back) or found
                    log.info("now at %r" % self.prompt)
                # a session that is not closed holds one of the hub's few shell
                # slots for minutes, so make sure it is closed even if this
                # process is cut short
                atexit.register(self.close)
                try:
                    self._settle()
                except NoPrompt as e:
                    self._close_channel()
                    if attempt >= self.attempts:
                        raise
                    wait = self.WEDGE_BACKOFF[min(attempt - 1,
                                                  len(self.WEDGE_BACKOFF) - 1)]
                    log.warn("%s waiting %ds for a session slot to expire and trying again"
                             % (e, wait))
                    time.sleep(wait)
                    continue
                return self
            full = "".join(self.transcript)
            self._close_channel()
            if TOO_MANY in full:
                # it is pointless to keep asking: this attempt took a slot too
                raise TooManyConnections(
                    "the hub answered %r. Every attempt holds a session slot of its own, so "
                    "stop connecting to it for about five minutes and try once. A reboot "
                    "clears them straight away, and the provisioning push needs no session "
                    "at all." % TOO_MANY)
            if attempt == 1:
                log.info("authenticated, but no CLI prompt: the hub's previous session is "
                         "still held and expires about three minutes after it was used")
            log.debug("attempt %d of %d: no prompt, waiting" % (attempt, self.attempts))
            if attempt < self.attempts:
                time.sleep(self.backoff[min(attempt - 1, len(self.backoff) - 1)])
        if no_password >= self.attempts:
            raise NoPrompt(
                "this hub never asked for a CLI password: ssh connects, the shell starts "
                "and `%s` never comes, %d times. That is not a password problem and not "
                "a held session - the shell is waiting on something inside the unit that "
                "is not answering it. Restart the unit; if it will not restart on request "
                "either, pull its power for ten seconds and plug it back in. Nothing on "
                "the unit has been changed." % (PW_PROMPT, no_password))
        raise NoPrompt(
            "the hub took the password but would not show its shell prompt, %d times over "
            "%d seconds: its few shell slots are all held. Every attempt takes one of its "
            "own, so connecting again now makes it worse - the thing that helps is leaving "
            "it completely alone. A slot is normally released about three minutes after it "
            "was last used, but a session that died while the hub was restarting its GUI "
            "has been seen to hold one indefinitely, and then **only a power cycle clears "
            "it**: unplug the unit, plug it back in, and run this again. Nothing on the "
            "unit has been changed." % (self.attempts, sum(self.backoff[:self.attempts - 1])))

    def close(self):
        """Leave politely.

        Deliberately does **not** run `auth expireAll`. That expires every
        session on the hub, and the expiry lands a moment later: a new session
        opened right afterwards is born already expired, shows its prompt and
        then never reads a thing. Measured on 2026-12-04 running sessions
        back to back - one would work, the next would sit dead for 40 seconds,
        the one after that would work again. A plain `exit` has none of that.

        `expire_sessions()` is still there for the one case it is actually for:
        the hub refusing new connections because its slots are full.
        """
        if self.ch is None:
            return
        try:
            self._send("exit")
            self._read_until(quiet=3.0, total=10)
        except (OSError, EOFError, CliError):
            # the session is being given up anyway, so a transport that has
            # already gone is not news - and raising here would come out of
            # the `with` block and look like the work failed
            pass
        self._close_channel()
        # runs on the error paths too, because __exit__ calls this however the
        # block ended. The caller uses it to remember that the hub is now
        # holding a slot for about three minutes.
        if self.on_close:
            try:
                self.on_close()
            except Exception as e:
                log.debug("on_close raised %s" % e)

    def expire_sessions(self):
        """Free every session slot on the hub, including this one.

        Only for recovery: afterwards the hub needs a few seconds before a new
        session will work, so leave a gap before reconnecting.
        """
        if self.ch is None:
            raise CliError("session is closed")
        try:
            self._send("auth expireAll")
            self._read_until(marker=self.prompt, quiet=4.0, total=25,
                             any_prompt=True)
        except (OSError, EOFError, CliError):
            pass
        self._close_channel()

    def __enter__(self):
        # `login()` hands back a session that is already open. Opening it
        # again here took a second of the hub's few shell slots and left it
        # to expire, for nothing.
        if self.ch is not None:
            return self
        return self.open()

    def __exit__(self, *exc):
        self.close()
        return False

    # ---- commands -------------------------------------------------------
    @staticmethod
    def _flat(s):
        return re.sub(r"\s+", "", s)

    def _strip_echo(self, text, cmd, strict=False):
        """Drop the command's own echo, however the hub chose to break it up.

        With `strict`, returns None when the echo is not there at all - which
        means the hub never read the command, however much else came back.
        """
        want = self._flat(cmd)
        acc = ""
        lines = text.split("\n")
        for i, line in enumerate(lines):
            acc += self._flat(line)
            if acc.endswith(want):
                return "\n".join(lines[i + 1:])
            if len(acc) > len(want) + 64:
                break
        return None if strict else text

    def raw(self, cmd, settle=6.0, limit=200000):
        """Send a command and return everything that comes back, unprocessed.

        No sentinel, no echo stripping, no prompt matching. `run` does all of
        that so callers get a clean answer, but it needs to know what the
        answer should look like - and on an unfamiliar firmware that is exactly
        what is not known. `help` prints a list containing the word `help`,
        which the strict echo match mistook for the echo and cut.

        Only for diagnosis, where a human reads the result.
        """
        # `diagnose` and `probe` are what somebody is asked to run when a unit
        # will not cooperate, so this must fail the way the rest of the module
        # does rather than with an AttributeError on a closed channel - and
        # `send` can write less than it was given, where `sendall` cannot.
        self._send(cmd)
        time.sleep(settle)
        buf = b""
        old = self.ch.gettimeout()
        self.ch.settimeout(0.5)
        try:
            while len(buf) < limit:
                try:
                    chunk = self.ch.recv(65536)
                except Exception:
                    break
                if not chunk:
                    break
                buf += chunk
        finally:
            try:
                self.ch.settimeout(old)
            except Exception:
                pass
        return buf.decode("utf-8", "replace")

    def run(self, cmd, total=90.0, sync=True, require=True):
        """Send one command and return its output.

        epsh echoes what it is sent and breaks the echo up as it pleases, so the
        prompt can appear in the middle of it and a reader that stops at the
        first prompt loses sync for every command after. A nonce command pins
        the end of the real output instead: its syntax error cannot appear
        anywhere else.

        Both lines go out together, before anything is read. Deciding when to
        send the nonce by watching for a pause does not work on this hardware -
        the hub pauses in the middle of its own echo for longer than any
        sensible quiet window, so the nonce goes out while epsh is still
        working on the first command, and from then on every reply read belongs
        to the command before it. epsh queues input happily, so sending both and
        then reading to the marker cannot desynchronise at all.
        """
        if self.ch is None:
            raise CliError("session is closed")
        if self._desynced:
            # the previous command was one whose reply we chose not to wait for,
            # so its output is still on its way. Drain it before asking anything
            # else, or this command's answer would be the last one's.
            junk = self._read_until(quiet=2.0, total=60)
            log.debug("drained %d bytes left over from the last command" % len(junk))
            self._desynced = False
            # The full ladder, not a quick one: the reason the last reply was
            # never waited for is usually that this unit is slow, and a
            # two-probe settle on a slow unit is what failed every other
            # command of a probe run on K0005169.
            self._settle()
        if not sync:
            self._send(cmd)
            self._read_until(marker=self.prompt, quiet=3.0, total=20,
                             any_prompt=True)
            self._desynced = True
            return ""
        body, partial = self._attempt(cmd, total)
        if body is None:
            # Nothing pinned the end of the output. Either the command was lost
            # the way the first command after login can be lost, or the hub is
            # still busy with it. Those want opposite responses, and they can be
            # told apart: epsh deals with one line at a time, so a probe sent now
            # is answered only if the hub has finished with - or never received -
            # what went before. An answered probe means the command was lost, so
            # it is sent again. Every CLI command this tool sends is idempotent,
            # so one that did land and gets sent twice costs nothing.
            if require and self._reading():
                log.info("the hub lost %r; sending it again" % cmd[:60])
                body, partial = self._attempt(cmd, total)
            if body is None:
                self._desynced = True
                if require:
                    raise CliError(
                        "no reply to %r within %.0fs, and the session stopped reading. "
                        "Nothing it would have changed was changed." % (cmd[:60], total))
                # some commands restart the GUI, which stops epsh answering for
                # a couple of minutes. Their output is not what proves they
                # worked, so the caller takes whatever arrived and moves on.
                log.debug("no reply to %r in %.0fs, carrying on" % (cmd[:60], total))
                body = partial
        log.debug("%s -> %s" % (cmd[:120], body.strip()[:200].replace("\n", " | ")))
        return body

    def _attempt(self, cmd, total):
        """Send a command with its nonce sentinel and read to the marker.

        Returns (body, partial): body is None when the marker never arrived, and
        partial is whatever did arrive, for a caller that does not insist.
        """
        nonce = "dvh%06x" % random.randrange(1 << 24)
        marker = "Syntax error next to '%s'" % nonce
        self._send(cmd)
        self._send("show configuration %s" % nonce)
        raw = self._read_until(contains=marker, quiet=None, total=total)
        text = ANSI.sub("", raw.replace("\r", ""))
        tail = text.rsplit(self.prompt, 1)[0] if self.prompt in text else text
        if marker not in text:
            return None, self._strip_echo(tail, cmd).strip("\n")
        text = text.split(marker, 1)[0]
        cut = text.rfind(nonce)
        if cut >= 0:
            text = text[:cut]
        text = text.rsplit(self.prompt, 1)[0] if self.prompt in text else text
        # The marker only proves the hub reached the end of what was sent.
        # Without the command's own echo it never read the command itself,
        # and whatever came back belongs to something else.
        body = self._strip_echo(text, cmd, strict=True)
        if body is None:
            log.debug("%r was answered but never echoed, so it was not read"
                      % cmd[:60])
            return None, ""
        return body.strip("\n"), None

    def _reading(self, timeout=6.0):
        """Is the hub taking input right now? Asked with a harmless parameter."""
        nonce = "dvh%06x" % random.randrange(1 << 24)
        marker = "Syntax error next to '%s'" % nonce
        self._send("show configuration %s" % nonce)
        return marker in self._read_until(contains=marker, quiet=None, total=timeout)

    def show(self, parameter):
        """One configuration parameter, or None if the hub does not have it.

        Without the syntax-error check a misspelt or build-specific parameter
        comes back as a fragment of the error message, which then gets stored or
        compared as though it were a value.
        """
        out = self.run("show configuration %s" % parameter)
        if "Syntax error" in out or "Unknown" in out:
            log.debug("the hub has no parameter %s" % parameter)
            return None
        m = re.search(re.escape(parameter) + r"\s*[:=]?\s*(.*)", out)
        return (m.group(1) if m else out).strip()

    def user_agent(self):
        """Serial, MAC, software version and model, in one line, from the CLI.

        `Device.UserAgent` reads
        `DolbyVoiceHub/5.0.3.436 (SN K0002213; MAC 00:d0:46:0e:0e:7e; MODEL VPU9000)`,
        which is the only place the software version is readable without the
        provisioning route, and a second independent source for the serial that
        the certificate already gave.
        """
        raw = self.show("Device.UserAgent") or ""
        m = re.search(r"DolbyVoiceHub/(?P<ver>[\d.]+)\s*\(SN\s*(?P<sn>\w+);\s*MAC\s*"
                      r"(?P<mac>[0-9a-fA-F:]{17});\s*MODEL\s*(?P<model>\w+)", raw)
        if not m:
            return {"raw": raw}
        return {"raw": raw, "software": m.group("ver"), "serial": m.group("sn").upper(),
                "mac": m.group("mac").lower(), "model": m.group("model").upper()}


def login(host, passwords, user="admin", port=22, attempts=None, backoff=None):
    """Open a session, trying each candidate password in turn.

    Returns (session, password). Raises CliError when none of them work.
    """
    tried = []
    for i, pw in enumerate(passwords):
        log.debug("trying CLI password of %d characters" % len(pw))
        # only the first candidate gets the long retries: once one password has
        # reached the prompt-waiting stage, more attempts only use up sessions
        try:
            tries = attempts if attempts else (4 if i == 0 else 2)
            s = Session(host, pw, user=user, attempts=tries, port=port,
                        backoff=backoff).open()
            return s, pw
        except LocalMode:
            # Nothing about this gets better with another password: there is
            # no password prompt to reach. It used to take one session per
            # candidate to find that out.
            raise
        except WrongPassword:
            tried.append(pw)
            log.info("CLI password %d of %d refused" % (len(tried), len(passwords)))
            # the hub throttles repeated attempts; let it settle
            time.sleep(5)
        except TooManyConnections:
            raise   # another password will not help, and would take another slot
        except NoPrompt:
            if i == len(passwords) - 1:
                raise
            log.warn("no prompt for candidate %d; trying the next password" % (i + 1))
    raise CliError(
        "none of the %d candidate CLI passwords were accepted. Three ways on: give the "
        "fleet's password, factory reset the unit (%s), which sets it back to 1739, "
        "or let the tool answer the unit's provisioning "
        "request and tell it what its password is - that needs no credentials at all."
        % (len(passwords), TAP_R))


def candidate_passwords(explicit=None, password_file=None):
    out = []
    for pw in (explicit or []):
        if pw not in out:
            out.append(pw)
    if password_file and os.path.exists(password_file):
        try:
            # Named by the user, so its encoding is not ours to assume - but
            # the console's locale is a worse guess than UTF-8, and a file
            # that will not decode has to say so rather than take the run
            # down inside a list comprehension of candidate passwords.
            with open(password_file, encoding="utf-8") as f:
                lines = f.read().splitlines()
        except (OSError, UnicodeDecodeError) as e:
            log.warn("could not read %s (%s), so only the passwords given on "
                     "the command line are tried" % (password_file, e))
            lines = []
        for line in lines:
            line = line.strip()
            if line and not line.startswith("#") and line not in out:
                out.append(line)
    for pw in DEFAULT_PASSWORDS:
        if pw not in out:
            out.append(pw)
    return out


def local_reboot(host, port=22, user="admin", timeout=60.0):
    """Restart a unit through the local shell its CLI falls back to.

    The last way in when everything else has gone: the control channel accepts
    `rebootDevice` and does nothing, epsh is not being served, and there is no
    agent on the unit to ask. The shell the hub offers instead has exactly one
    command that is worth anything, and it is the one that mends all of it.

    Returns True when `reboot` was typed at that shell.
    """
    _shim()
    sock = t = ch = None
    try:
        sock = socket.create_connection((host, port), timeout=20)
        t = paramiko.Transport(sock)
        t.start_client(timeout=25)
        try:
            t.auth_none(user)
        except paramiko.BadAuthenticationType:
            t.auth_password(user, "")
        ch = t.open_session(timeout=25)
        ch.get_pty(term="vt100", width=TERM_COLS, height=TERM_ROWS)
        ch.invoke_shell()
        ch.settimeout(1.0)
        seen = ""
        end = time.time() + timeout
        while time.time() < end:
            try:
                chunk = ch.recv(65536)
            except socket.timeout:
                continue
            except Exception:
                break
            if not chunk:
                break
            seen += chunk.decode("utf-8", "replace")
            if LOCAL_PROMPT in seen or PW_PROMPT in seen:
                break
        if LOCAL_MODE not in seen and LOCAL_PROMPT not in seen:
            log.debug("no local shell on %s: %r" % (host, seen[-120:]))
            return False
        log.info("its CLI is in local mode, whose one command is `reboot`")
        ch.sendall(b"reboot\n")
        time.sleep(2)
        return True
    except Exception as e:
        log.debug("could not reach %s's local shell: %s" % (host, e))
        return False
    finally:
        for thing in (ch, t):
            try:
                if thing is not None:
                    thing.close()
            except Exception:
                pass
