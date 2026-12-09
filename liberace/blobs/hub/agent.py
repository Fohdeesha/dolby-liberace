#!/usr/bin/env python3
"""Runs on the hub, as root, under Dolby OS. Python 3.5 only: no f-strings.

The polyglot flag_devtools payload downloads this file and starts it in the
background before exec'ing the real GUI binary, so it outlives the shell that
started it. It polls the control server for jobs, runs them and posts the
results back. Nothing is installed and nothing is left running once the tool
calls `exit`.

Placeholders __SERVER__ and __HUBID__ are filled in when the control server
serves this file.
"""
import json
import os
import signal
import struct
import subprocess
import sys
import time

SERVER = "__SERVER__"
HUBID = "__HUBID__"
RUNID = "__RUNID__"
PIDFILE = "/tmp/.dvh-agent.pid"
# What this agent's own command line contains, so a pid can be checked rather
# than taken on trust before it is killed.
AGENT_NAME = ".dvh-agent"
STARTFILE = "/tmp/.dvh-starts"  # removed by the tool at the end; see HUB_LEFTOVERS
POLL = 1.5
STRANDED = 1800.0  # give up if nothing has talked to us for half an hour
HEARTBEAT_STALE = 60.0  # a pidfile older than this means its owner is stuck

try:
    from urllib.request import urlopen, Request
except ImportError:  # pragma: no cover - python 2 would be a surprise
    from urllib2 import urlopen, Request  # noqa



# ---------------------------------------------------------------- transport
def post(path, body, ctype="application/octet-stream", timeout=120):
    if isinstance(body, str):
        body = body.encode("utf-8")
    req = Request(SERVER + path, data=body)
    req.add_header("Content-Type", ctype)
    req.add_header("X-Hub-Id", HUBID)
    req.add_header("X-Dvh-Run", RUNID)
    return urlopen(req, timeout=timeout).read()


def get(path, timeout=30):
    req = Request(SERVER + path)
    req.add_header("X-Hub-Id", HUBID)
    req.add_header("X-Dvh-Run", RUNID)
    return urlopen(req, timeout=timeout).read()


# ------------------------------------------------------------------- probes
BIOSW = "/usr/dolby/data/.dvh/biosw"


def biosw(*args):
    """The C helper that reaches BIOS_CNTL.

    BIOS_CNTL is at 00:1f.5 offset 0xDC. The firmware leaves that function out
    of the kernel's PCI enumeration, so it is not in /proc/bus/pci and not in
    extended config space either: only a 32-bit write to the 0xCF8 port gets
    there, which nothing in Python can do. (The register at *1f.0* offset 0xDC
    is a different one and reads differently - mistaking it for BIOS_CNTL is
    what made an earlier version of this think it had set BIOSWE when it had
    not.)
    """
    p = subprocess.Popen([BIOSW] + [str(a) for a in args],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out, err = p.communicate()
    return p.returncode, out.decode("utf-8", "replace").strip()


def bios_cntl(value=None):
    """BIOS_CNTL now, optionally setting or clearing BIOSWE first."""
    if not os.path.exists(BIOSW):
        raise IOError("the biosw helper is not on the hub yet")
    if value is not None:
        biosw("set" if value else "clear")
    rc, out = biosw("get")
    return int(out.split()[0], 16)


def msr(index, cpu=0):
    with open("/dev/cpu/%d/msr" % cpu, "rb") as f:
        f.seek(index)
        return struct.unpack("<Q", f.read(8))[0]


_PYTHON_CMD = []


def python_cmd():
    """How to start this interpreter again, as a shell command.

    `sys.executable` is not enough on its own. The interpreter this tool
    carries names /lib64/ld-linux-x86-64.so.2 as its ELF interpreter and the
    hub has no /lib64, so exec'ing that path fails with ENOENT about a file
    that is plainly there - it is started through the loader the firmware does
    have, and anything that starts another copy has to do the same.

    Every candidate is tried rather than reasoned about, because the answer
    decides whether the writer runs at all - and worked out once, because it
    cannot change while this process lives and `facts()` is asked by the
    check-in, by every liveness probe and before every BIOS_CNTL read.
    """
    if _PYTHON_CMD:
        return _PYTHON_CMD[0]
    exe = sys.executable or "python3"
    tries = []
    try:
        argv0 = open("/proc/self/cmdline", "rb").read().split(b"\0")[0]
        argv0 = argv0.decode("utf-8", "replace")
        if "ld-linux" in argv0:
            tries.append(argv0 + " " + exe)
    except Exception:
        pass
    tries.append(exe)
    for ld in ("/lib64/ld-linux-x86-64.so.2", "/lib/ld-linux-x86-64.so.2"):
        tries.append(ld + " " + exe)
    tries.append("python3")
    for cmd in tries:
        try:
            p = subprocess.Popen(cmd.split() + ["-c", ""],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                # Bounded, because everything waits on this: the check-in,
                # every liveness probe and every BIOS_CNTL read ask for the
                # facts, and a candidate that hangs rather than failing would
                # make the agent look dead from off the unit - the one state
                # that is indistinguishable from a payload that never ran.
                p.communicate(timeout=20)
            except Exception:
                try:
                    p.kill()
                    p.communicate(timeout=5)
                except Exception:
                    pass
                continue
            if p.returncode == 0:
                _PYTHON_CMD.append(cmd)
                return cmd
        except Exception:
            continue
    _PYTHON_CMD.append("python3")
    return "python3"


def facts():
    """Everything about the hub worth knowing before a flash, gathered as root."""
    f = {"uid": os.getuid(), "pid": os.getpid(), "time": time.time()}
    try:
        f["python"] = python_cmd()
    except Exception as e:
        f["python_error"] = str(e)
    try:
        f["uname"] = " ".join(os.uname())
    except Exception:
        pass
    try:
        bc = bios_cntl()
        f["bios_cntl"] = bc
        f["biosw"] = bc & 1
        f["ble"] = (bc >> 1) & 1
        f["smm_bwp"] = (bc >> 5) & 1
        f["eiss"] = (bc >> 7) & 1
    except Exception as e:
        f["bios_cntl_error"] = str(e)
    try:
        f["bootguard_msr_13a"] = msr(0x13A)
    except Exception as e:
        f["bootguard_error"] = str(e)
    for key, path in (("serial", "Device.SerialNumber"), ("model", "Device.Model")):
        try:
            with open("/usr/dolby/data/.client.json") as fh:
                cfg = json.load(fh)
            f[key] = cfg.get(path)
        except Exception:
            pass
    try:
        with open("/proc/cpuinfo") as fh:
            for line in fh:
                if line.startswith("model name"):
                    f["cpu"] = line.split(":", 1)[1].strip()
                    break
    except Exception:
        pass
    try:
        f["uptime"] = float(open("/proc/uptime").read().split()[0])
    except Exception:
        pass
    f["starts"] = starts()
    return f


# -------------------------------------------------------------------- jobs
def run_sh(cmd, timeout=600):
    """Run a shell command and return its output.

    The output goes to a file rather than a pipe: a command that leaves anything
    running in the background (restarting the hub's GUI, for one) hands that
    child the same stdout, and reading a pipe then blocks until the child exits
    as well, which can be never.
    """
    path = "/tmp/.dvh-out.%d" % os.getpid()
    timed_out = False
    with open(path, "w+b") as f:
        # Its own process group, so a job that runs out of time takes its
        # children with it. `p.kill()` killed the `sh` and left flashrom or
        # spi.py running unowned on the SPI controller while the next job
        # started - two things on one controller with no lock between them.
        p = subprocess.Popen(["sh", "-c", cmd], stdout=f, stderr=subprocess.STDOUT,
                             stdin=open(os.devnull, "rb"), preexec_fn=os.setsid)
        start = time.time()
        while p.poll() is None:
            if time.time() - start > timeout:
                timed_out = True
                try:
                    os.killpg(os.getpgid(p.pid), signal.SIGKILL)
                except Exception:
                    try:
                        p.kill()
                    except Exception:
                        pass
                break
            time.sleep(0.1)
        f.flush()
        f.seek(0)
        out = f.read()
    try:
        os.unlink(path)
    except Exception:
        pass
    res = {"rc": -9 if timed_out else p.returncode, "out": out.decode("utf-8", "replace")}
    if timed_out:
        res["timeout"] = True
    return res


def job_fetch(job):
    data = get(job["url"], timeout=300)
    path = job["path"]
    d = os.path.dirname(path)
    if d and not os.path.isdir(d):
        os.makedirs(d)
    with open(path, "wb") as f:
        f.write(data)
    if job.get("mode"):
        os.chmod(path, job["mode"])
    return {"bytes": len(data), "path": path}


def job_upload(job):
    with open(job["path"], "rb") as f:
        data = f.read()
    post("/upload/" + job["name"], data, timeout=900)
    return {"bytes": len(data), "name": job["name"]}


def job_biosw(job):
    """Set or clear BIOSWE and report whether it stuck."""
    want = 1 if job["enable"] else 0
    before = bios_cntl()
    after = bios_cntl(want)
    return {"before": before, "after": after, "biosw": after & 1,
            "stuck": (after & 1) == want}


HANDLERS = {
    "sh": lambda j: run_sh(j["cmd"], j.get("limit", 600)),
    "fetch": job_fetch,
    "upload": job_upload,
    "facts": lambda j: facts(),
    "biosw": job_biosw,
}


# -------------------------------------------------------------------- main
def serve():
    # the tool's control server may not be listening yet, or may be restarted
    # between commands, so a failed check-in is never fatal
    for attempt in range(10):
        try:
            post("/hello", json.dumps(facts()), "application/json", timeout=30)
            break
        except Exception:
            time.sleep(min(2 ** attempt, 30))
    keep_beating()
    idle = 0
    backoff = POLL
    last_contact = time.time()
    while True:
        beat()
        try:
            raw = get("/job").decode("utf-8").strip()
            backoff = POLL
            last_contact = time.time()
        except Exception:
            # nothing is driving us: back off so an idle hub stays quiet, but not
            # so far that the next command has to wait for us
            if time.time() - last_contact > STRANDED:
                return  # nobody has talked to us for half an hour: stop existing
            backoff = min(backoff * 2, 10.0)
            time.sleep(backoff)
            continue
        if not raw:
            idle += 1
            time.sleep(POLL if idle < 20 else (5.0 if idle < 100 else 10.0))
            continue
        idle = 0
        try:
            job = json.loads(raw)
        except ValueError:
            continue
        if job.get("op") == "exit":
            # the tool's last job: take ourselves and our files away in one go,
            # so nothing depends on this process still being polled afterwards
            removed = []
            for path in job.get("rm", []):
                try:
                    run_sh("rm -rf '%s'" % path, 60)
                    removed.append(path)
                except Exception:
                    pass
            try:
                post("/result/" + str(job["id"]),
                     json.dumps({"ok": True, "bye": True, "removed": removed}),
                     "application/json")
            except Exception:
                pass
            release_slot()
            return
        try:
            res = HANDLERS[job["op"]](job)
            res["ok"] = True
        except Exception as e:
            res = {"ok": False, "error": "%s: %s" % (type(e).__name__, e)}
        for _ in range(3):
            try:
                post("/result/" + str(job["id"]), json.dumps(res), "application/json")
                break
            except Exception:
                time.sleep(2)


def claim_slot():
    """Create the pidfile atomically. False means another agent already has it.

    CEF restarts the renderer this agent's payload stands in for every few
    seconds, so the payload runs over and over and this is what keeps exactly
    one agent alive. A live pid is not enough on its own: an agent that is stuck
    would hold the slot for ever, so the owner also has to have touched the
    pidfile recently.
    """
    for _ in range(2):
        try:
            fd = os.open(PIDFILE, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.write(fd, str(os.getpid()).encode())
            os.close(fd)
            bump_starts()
            return True
        except OSError:
            pass
        try:
            pid = int(open(PIDFILE).read().strip())
            fresh = time.time() - os.path.getmtime(PIDFILE) < HEARTBEAT_STALE
        except Exception:
            pid, fresh = None, False
        if pid and pid != os.getpid():
            try:
                os.kill(pid, 0)
                if fresh:
                    return False
                # Only if it really is one of ours. The pidfile outlives an
                # agent that was killed rather than stopped, and by the time
                # the next one starts that number can belong to anything on
                # the unit.
                if is_agent(pid):
                    os.kill(pid, 9)
            except OSError:
                pass
        try:
            os.unlink(PIDFILE)
        except Exception:
            return False
    return False


def is_agent(pid):
    """Is that pid one of ours? Read off the process, not assumed."""
    try:
        with open("/proc/%d/cmdline" % pid, "rb") as f:
            argv = f.read().decode("utf-8", "replace")
    except Exception:
        return False
    return AGENT_NAME in argv


def beat():
    try:
        os.utime(PIDFILE, None)
    except Exception:
        pass


def keep_beating():
    """Touch the pidfile from a thread, for as long as this agent lives.

    The heartbeat used to be touched once per poll and not at all while a job
    ran, and `claim_slot` treats a pidfile older than HEARTBEAT_STALE as a
    stuck owner and kills it. So with the payload in place - where the browser
    re-runs it every few seconds and each run starts another agent - any job
    longer than a minute got its agent killed by the next agent to start.
    That is the "watchdog that kills it every 60-80 s" this tool has blamed
    the hub's GUI for: nothing on the hub was killing anything.

    Measured on K0008009: a 100 s job, agent gone at 60 s, the job's own
    process finished untouched at exactly 100 s, `starts` 1 -> 2.
    """
    import threading

    def loop():
        while True:
            beat()
            time.sleep(HEARTBEAT_STALE / 4.0)

    t = threading.Thread(target=loop)
    t.daemon = True
    t.start()
    return t


def release_slot():
    """Remove the pidfile, but only while it is still ours.

    An agent left over from an earlier run exits as soon as it is told to, and if
    it took the pidfile with it unconditionally it would free the slot belonging
    to the agent that is actually working - which starts another one, and another
    one, every few seconds.
    """
    try:
        if int(open(PIDFILE).read().strip()) == os.getpid():
            os.unlink(PIDFILE)
    except Exception:
        pass


def bump_starts():
    """Count how many agents have taken the slot since the hub booted.

    More than one means the payload has started an agent again after the first
    one stopped, which is what a payload that disturbs a running agent does. The
    tool asks for this number to decide whether an agent it finds can be trusted
    with a job that takes a minute.
    """
    try:
        n = starts() + 1
        with open(STARTFILE, "w") as f:
            f.write(str(n))
    except Exception:
        pass


def starts():
    try:
        return int(open(STARTFILE).read().strip())
    except Exception:
        return 0


def daemonise():
    if os.fork():
        os._exit(0)
    os.setsid()
    if os.fork():
        os._exit(0)
    # SIGCHLD is deliberately left alone. With SIG_IGN every child is reaped
    # behind subprocess's back and `Popen.returncode` comes back 0 for
    # everything, so `rc` meant nothing: `Control.sh(check=True)` could never
    # fire, and `python_cmd()` accepted any candidate that could be exec'd.
    os.chdir("/")
    for fd in (0, 1, 2):
        try:
            nf = os.open(os.devnull, os.O_RDWR)
            os.dup2(nf, fd)
            if nf > 2:
                os.close(nf)
        except Exception:
            pass


if __name__ == "__main__":
    if "--foreground" not in sys.argv:
        daemonise()
    if not claim_slot():
        # Another agent of this run already holds the slot. Said out loud:
        # exiting quietly looks, from off the unit, exactly like a payload
        # that cannot run, and the run then waits out its whole patience and
        # reports the agent as starting and dying.
        try:
            get("/m/agentlive", timeout=10)
        except Exception:
            pass
        sys.exit(0)
    try:
        serve()
    finally:
        release_slot()
