"""Exercise the CLI driver's awkward cases against a fake epsh, offline.

Every one of these was a real failure on the hardware first, and each was found
by accident rather than by design. A stand-in for the hub's shell makes them
repeatable:

  * a command whose reply never comes because the hub lost it - the probe is
    answered, so it is sent again;
  * a session that stops reading altogether - the probe is not answered either,
    so it fails as a session problem rather than hanging;
  * a transport that has gone away - `sendall` raises socket.error, which has to
    become a CliError or it sails past every handler built for session trouble;
  * output the hub broke up across reads, with the prompt landing inside the
    echo, which is what the nonce sentinel exists for.

usage: python -I tests/test_cli_logic.py
"""
import os
import socket
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import inspect as _inspect

from liberace.engine import cli, log  # noqa: E402

FAILED = []


def check(name, got, want):
    ok = got == want
    print("  %-48s %-22s %s" % (name, repr(got)[:22], "ok" if ok else "WANTED %r" % (want,)))
    if not ok:
        FAILED.append(name)


PARAMS = {
    "Device.SerialNumber": "K0002213",
    "Device.Model": "VPU9000",
}


class FakeEpsh:
    """Enough of the hub's shell to drive the real reader.

    `lose` drops that many incoming lines on the floor without answering, which
    is what the hub does to a command sent before it starts reading. `dead`
    stops answering anything. `dribble` hands the reply back a few bytes at a
    time, because the real thing does and it is what broke the first reader.
    """

    def __init__(self, lose=0, dead=False, dribble=False, closed=False):
        self.lose = lose
        self.dead = dead
        self.dribble = dribble
        self.closed = closed
        self.out = b""
        self.sent = []

    def settimeout(self, t):
        pass

    def close(self):
        self.closed = True

    def sendall(self, data):
        if self.closed:
            raise socket.error("Socket is closed")
        for line in data.decode().splitlines():
            if not line:
                continue
            self.sent.append(line)
            if self.dead:
                continue
            if self.lose > 0:
                self.lose -= 1
                continue
            self._answer(line)

    def _answer(self, line):
        reply = line + "\r\r\n"
        if line.startswith("show configuration "):
            name = line.split(None, 2)[2]
            if name in PARAMS:
                reply += PARAMS[name] + "\r\r\n"
            else:
                reply += "Syntax error next to '%s'\r\r\n" % name
        self.out += (reply + cli.PROMPT).encode()

    def recv(self, n):
        if not self.out:
            raise socket.timeout()
        if self.dribble:
            take = min(8, len(self.out))
        else:
            take = min(n, len(self.out))
        chunk, self.out = self.out[:take], self.out[take:]
        return chunk


def session(**kw):
    s = cli.Session("192.0.2.1", "x")
    s.ch = FakeEpsh(**kw)
    return s


def main():
    log.VERBOSE = False

    print("a straightforward command")
    s = session()
    check("the value comes back", s.show("Device.SerialNumber"), "K0002213")
    check("a parameter it does not have is None", s.show("Device.Nope"), None)
    check("two lines went out per command", len(s.ch.sent), 4)

    print("\noutput handed back a few bytes at a time")
    s = session(dribble=True)
    check("still reassembled", s.show("Device.Model"), "VPU9000")

    print("\nthe hub loses the first command")
    s = session(lose=1)
    # the real command is dropped, the sentinel answers, so the probe finds the
    # hub reading and the command is sent again
    check("sent again and answered", s.show("Device.SerialNumber"), "K0002213")
    check("the command really was sent twice",
          len([x for x in s.ch.sent if x.endswith("Device.SerialNumber")]), 2)

    print("\nthe session stops reading")
    s = session(dead=True)
    why = ""
    try:
        s.run("show configuration Device.SerialNumber", total=1.0)
        FAILED.append("a dead session did not raise")
    except cli.CliError as e:
        why = str(e)
    check("fails as a session problem", "stopped reading" in why, True)
    check("and says nothing was changed", "was changed" in why, True)

    print("\nthe transport has gone away")
    s = session(closed=True)
    try:
        s.run("show configuration Device.SerialNumber", total=1.0)
        FAILED.append("a closed transport did not raise CliError")
    except cli.CliError as e:
        check("a closed socket is a CliError", "closed while sending" in str(e), True)
    except OSError as e:
        FAILED.append("a closed transport raised OSError: %s" % e)

    print("\na command we choose not to wait for")
    s = session(dead=True)
    out = s.run("devtools set-cmdline-switch x", total=1.0, require=False)
    check("returns what little there was", out, "")
    check("and marks the session out of step", s._desynced, True)

    print("\nclosing a session whose transport has gone")
    s = session()
    s.show("Device.SerialNumber")
    s.ch.closed = True
    raised = None
    try:
        s.close()
    except Exception as e:
        raised = e
    check("close() does not raise", raised, None)
    check("and the channel is let go", s.ch, None)

    print("\nthe context manager must not open an open session again")
    # login() hands back a session that is already open; opening it again took a
    # second of the hub's few shell slots and left it to expire, for nothing
    s = session()
    opened = []
    real_open = s.open

    def counting_open():
        opened.append(1)
        return real_open()

    s.open = counting_open
    raised = None
    try:
        with s as sess:
            sess.show("Device.Model")
            sess.ch.closed = True
    except Exception as e:
        raised = e
    check("leaving the block does not raise", raised, None)
    check("an open session is not opened again", opened, [])

    print("\nbut a closed one still opens on entry")
    s2 = session()
    s2.ch = None
    tried = []
    s2.open = lambda: tried.append(1) or s2
    with s2:
        pass
    check("a closed session is opened", tried, [1])

    print("\nquoting the payload the hub needs")
    check("a plain argument", cli.quote_arg("a b"), '"a b"')
    check("an inner quote is backslashed", cli.quote_arg('exec /usr/bin/gui "$@"'),
          '"exec /usr/bin/gui \\"$@\\""')

    print("\nthe echo stripper")
    s = session()
    check("echo broken across lines is dropped",
          s._strip_echo("show configuration\n Device.SerialNumber\nK0002213",
                        "show configuration Device.SerialNumber"),
          "K0002213")

    print("\npassword candidates")
    check("the factory default is always last",
          cli.candidate_passwords(["abc"])[-1], cli.DEFAULT_PASSWORDS[0])
    check("duplicates are dropped", cli.candidate_passwords(["1739", "1739"]), ["1739"])

    # The hub has more than one menu - `cli-config` opens `cli-config>` - and a
    # unit left in one, or a firmware that names its shell anything else, used
    # to fail the whole run with a message about passwords.
    print("\nwhatever prompt the hub shows")
    cases = [
        ("the usual one", "something\nDolbyCli>", "DolbyCli>"),
        ("a submenu", "something\ncli-config>", "cli-config>"),
        ("a renamed shell", "banner\nDolbyVoice>", "DolbyVoice>"),
        ("trailing space", "x\nDolbyCli> ", "DolbyCli>"),
        ("indented", "x\n   room-setup> ", "room-setup>"),
        ("no prompt at all", "just output", None),
        ("a greater-than in prose", "4 > 3 is true", None),
        ("nothing", "", None),
    ]
    for name, text, want in cases:
        check(name, cli.at_prompt(text), want)

    check("a session starts expecting the usual one",
          cli.Session("h", "pw").prompt, cli.PROMPT)

    # A hub that never asks for the password is not a hub holding a session.
    # Measured on K0008009 on 2026-12-09: ssh connected, the shell started,
    # `Enter password:` never came, four times - and the run reported that the
    # hub had taken the password and withheld its prompt, which sends anybody
    # reading it after the wrong thing.
    print("")
    print("the shell says which of the two silences it hit")
    import socket as _socket

    class _Dead:
        """A session whose hub never prints anything."""

        def __init__(self):
            self.ch = self
            self.transport = self
            self.sent = []

        def recv(self, n):
            raise _socket.timeout()

        def sendall(self, b):
            self.sent.append(b)

        def close(self):
            pass

    sess = cli.Session("h", "pw", attempts=2)
    was = (sess._spawn, cli.time.sleep)
    try:
        cli.time.sleep = lambda n: None
        sess._spawn = lambda: setattr(sess, "ch", _Dead()) or setattr(
            sess, "transport", _Dead())
        try:
            sess.open()
            got = "no exception"
        except cli.NoPrompt as e:
            got = str(e)
        except Exception as e:
            got = "%s: %s" % (type(e).__name__, e)
    finally:
        (sess._spawn, cli.time.sleep) = was
    check("it names the missing password prompt",
          "never asked for a CLI password" in got, True)
    check("and does not blame held sessions",
          "shell slots are all held" in got, False)

    # The hub says what is wrong in as many words, and offers the cure.
    print("")
    print("local mode is recognised, not retried")

    class _Local(_Dead):
        def __init__(self):
            _Dead.__init__(self)
            self.said = False

        def recv(self, n):
            if self.said:
                raise _socket.timeout()
            self.said = True
            return (b"Shell server not available. Running in local mode."
                    b"\r\nDolby> ")

    sess = cli.Session("h", "pw", attempts=4)
    was = (sess._spawn, cli.time.sleep)
    tries = []
    try:
        cli.time.sleep = lambda n: None

        def spawn():
            tries.append(1)
            sess.ch = _Local()
            sess.transport = _Local()
        sess._spawn = spawn
        try:
            sess.open()
            got = "no exception"
        except cli.LocalMode as e:
            got = str(e)
        except Exception as e:
            got = "%s: %s" % (type(e).__name__, e)
    finally:
        (sess._spawn, cli.time.sleep) = was
    check("it is its own kind of failure", "shell server is not running" in got, True)
    check("and it is not retried four times", len(tries), 1)
    check("LocalMode is still a CliError",
          issubclass(cli.LocalMode, cli.CliError), True)
    src = _inspect.getsource(cli.local_reboot)
    check("the recovery types reboot at that shell",
          'b"reboot' in src, True)
    check("and it is the only command it sends",
          src.count("sendall("), 1)

    print("")
    if FAILED:
        print("%d FAILED: %s" % (len(FAILED), ", ".join(FAILED)))
        return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
