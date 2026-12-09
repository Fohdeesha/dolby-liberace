"""The command line, for Linux and for anyone who prefers it on Windows.

The subcommand always comes first and every option belongs to it. The old tool
had `--writer` and `--yes` as global flags that had to go *before* the
subcommand, which caught people out, so there are no global flags here.
"""
import argparse
import os
import sys

from ..engine import (blobs, cli, control, dapi, diagnose, discover, identify,
                      job, log, peek, probe, pukey, stage, state, syslog)


SYSLOG_HELP = ("have the unit stream its own log here for the length of the run "
               "and fold it into the log file. Needs inbound UDP 5514, and turns "
               "the log file on by itself")


def _add_common(p):
    p.add_argument("host", nargs="?", help="the hub's address; omit to search for one")
    p.add_argument("--debug", action="store_true", help="write a detailed log")
    p.add_argument("--log", metavar="FILE", help="where to write the detailed log")


def _opts(a, **extra):
    kw = dict(extra)
    for name in ("yes", "writer", "mode", "no_write", "keep_agent", "keep_payload",
                 "syslog",
                 "keep_cdp", "fresh_payload", "serial", "password", "password_file",
                 "flag_path", "fetch", "shape", "bring_python",
                 "wait", "tries", "port", "refresh", "boot_order", "microcode",
                 "any_reference"):
        if hasattr(a, name):
            kw[name] = getattr(a, name)
    if getattr(a, "reboot", None) is not None:
        kw["reboot"] = a.reboot
    return job.Options(**kw)


def resolve_host(a):
    if getattr(a, "host", None):
        return a.host
    log.step("no address given, looking for a hub")
    hubs = discover.scan()
    if not hubs:
        log.warn("no hub found on this subnet")
        _nothing_found()
        log.die("give an address once you have one")
    if len(hubs) > 1:
        for h in hubs:
            log.info(identify.describe(h))
        log.die("%d hubs found; name the one you mean" % len(hubs))
    return hubs[0]["host"]


def _nothing_found():
    """Why a sweep finds nothing, which is almost never "there is no hub"."""
    log.info("a unit bought second hand keeps the address its last owner gave "
             "it, so it can be plugged in, powered up and answering - on "
             "somebody else's subnet. It will not show up in a sweep of yours.")
    log.info("the unit's MAC starts 00:d0:46. If your switch has learned it, "
             "the unit is alive and the address is the only thing missing:")
    log.info("  show mac-address ethernet <port>      is it there at all")
    log.info("  show lldp neighbors detail ports <port>   these hubs speak "
             "LLDP-MED, whose management address TLV is the address itself")
    log.info("  show arp ethernet <port>              what it has ARPed for")
    log.info("your DHCP server's leases are worth a look too, though a unit "
             "with a static address will not have one.")
    log.info("with the address, every command here takes it: "
             "`dolby-liberace diagnose <address>`")
    log.info("failing all that, factory reset it: %s. That puts it back on "
             "DHCP with the CLI password at 1739." % cli.TAP_R)


def cmd_scan(a):
    hubs = discover.scan(subnet=a.subnet, all_interfaces=a.all_interfaces)
    if not hubs:
        log.warn("no hubs found on this subnet")
        _nothing_found()
        return 1
    log.ok("%d hub%s" % (len(hubs), "" if len(hubs) == 1 else "s"))
    return 0


def cmd_info(a):
    res = discover.one(resolve_host(a))
    if not res["is_hub"]:
        return 1
    if res.get("serial_id"):
        key = pukey.fmt(pukey.build(res["serial_id"])[0]).upper()
        log.info("power user key: %s" % key)
    for k in ("cert_subject", "ssh_banner", "why"):
        if res.get(k):
            log.info("%-14s %s" % (k, res[k]))
    return 0


def cmd_unlock(a):
    host = resolve_host(a)
    j = job.Job(host, _opts(a))
    try:
        return 0 if j.unlock() else 1
    except (job.JobError, cli.CliError) as e:
        log.fail(str(e))
        return 1


def cmd_stockcheck(a):
    host = resolve_host(a)
    j = job.Job(host, _opts(a))
    try:
        f = j.stockcheck()
    except (job.JobError, cli.CliError) as e:
        log.fail(str(e))
        return 1
    # With `--expect`, the exit code answers one question rather than "is this
    # unit in either of the two states I know". Without it a check run after an
    # unlock passed on a unit that was still stock, which is a gate that cannot
    # fail for the reason it exists.
    want = getattr(a, "expect", None)
    if want:
        if f.get(want):
            log.ok("this unit is %s, which is what was expected" % want)
            return 0
        log.fail("this unit is not %s" % want)
        return 2
    return 0 if (f["stock"] or f["fixed"]) else 2


def cmd_restore(a):
    host = resolve_host(a)
    j = job.Job(host, _opts(a))
    try:
        return 0 if j.restore_stock(reference=a.reference,
                                    reboot=a.reboot is not False) else 1
    except (job.JobError, cli.CliError) as e:
        log.fail(str(e))
        return 1


def cmd_reboot(a):
    host = resolve_host(a)
    j = job.Job(host, _opts(a))
    try:
        ok = j.reboot(attempts=a.attempts, use_agent=not a.no_agent)
    except (job.JobError, cli.CliError) as e:
        log.fail(str(e))
        return 1
    if ok:
        log.ok("the unit is back up")
        return 0
    log.warn("it did not come back in time")
    return 1


def cmd_ask(a):
    """What the unit says about itself over its own control channel."""
    host = resolve_host(a)
    if not dapi.reachable(host):
        log.fail("%s is not answering on tcp/%d, so it has no control channel"
                 % (host, dapi.PORT_WSS))
        return 1
    try:
        with dapi.Dapi(host) as d:
            told = d.info()
            objs = len(d.objects())
    except dapi.DapiError as e:
        log.fail(str(e))
        return 1
    log.ok("%s published %d objects, with no credentials asked for" % (host, objs))
    for k, _ in dapi.Dapi.INFO:
        if told.get(k) not in (None, ""):
            log.info("%-14s %s" % (k, told[k]))
    if told.get("software"):
        log.info("%-14s %s" % ("software", told["software"]))
    if told.get("serial"):
        sid = identify.serial_id(told["serial"])
        if sid:
            log.info("%-14s %s" % ("power user key",
                                   pukey.fmt(pukey.build(sid)[0]).upper()))
    return 0


def cmd_sh(a):
    """Run a command as root on the hub, for diagnosis."""
    host = resolve_host(a)
    j = job.Job(host, _opts(a))
    try:
        j.identify()
        # `--syslog` was taken and ignored here, which is worse than not
        # offering it: the whole reason to use this command is to find out
        # what a unit is doing, and the unit's own log is half of that.
        with j.hub_log(), j.control() as ctl:
            j.root(ctl)
            out = ctl.sh(" ".join(a.command), timeout=a.timeout, check=False)
            print(out.rstrip())
            if not a.keep_agent:
                j.phase_finish(ctl)
    except (job.JobError, cli.CliError) as e:
        log.fail(str(e))
        return 1
    return 0


def cmd_pull(a):
    """Copy files off a unit through its browser, with no root."""
    from ..engine import peek, state
    host = resolve_host(a)
    out = a.outdir or (state.program_dir() if state._writable(state.program_dir())
                       else state.data_root())
    got = peek.pull(host, cli.candidate_passwords(a.password, a.password_file),
                    a.path, out, port=a.port)
    if not got:
        log.fail("nothing came off that unit")
        return 1
    log.ok("%d of %d files are here, in %s" % (len(got), len(a.path), out))
    return 0


def cmd_bootorder(a):
    """Show the unit's boot order, or make removable media first, or put it back."""
    from ..engine import bootorder
    host = resolve_host(a)
    j = job.Job(host, _opts(a))
    try:
        j.identify()
        with j.control() as ctl:
            j.root(ctl)
            if a.what == "show":
                for line in bootorder.show(ctl).strip().splitlines():
                    log.info(line)
            elif a.what == "usb-first":
                if not bootorder.make_removable_first(ctl, j.st):
                    return 1
            else:
                if not bootorder.restore_order(ctl, j.st):
                    return 1
            if not a.keep_agent:
                j.phase_finish(ctl)
    except (job.JobError, cli.CliError) as e:
        log.fail(str(e))
        return 1
    return 0


def cmd_board(a):
    """Read the things full mode must not assume: Boot Guard, the flash part."""
    host = resolve_host(a)
    j = job.Job(host, _opts(a))
    try:
        j.identify()
        with j.hub_log(), j.control() as ctl:
            j.root(ctl)
            got = j.check_board(ctl)
            bg = got.get("bootguard")
            if bg == "off":
                log.ok("Boot Guard is off, so full mode is allowed on this board")
            else:
                log.warn("Boot Guard reads %s, so full mode will refuse on this board"
                         % (bg or "unknown"))
            if not a.keep_agent:
                j.phase_finish(ctl)
    except (job.JobError, cli.CliError) as e:
        log.fail(str(e))
        return 1
    return 0


def cmd_microcode(a):
    """Show, or bring up to date, the CPU microcode in a unit's BIOS."""
    from ..engine import microcode as mc
    host = resolve_host(a)
    j = job.Job(host, _opts(a))
    try:
        j.identify()
        with j.control() as ctl:
            facts = j.root(ctl)
            # Only `phase_backup` used to stage it, so on a tidy unit both
            # microcode commands failed three times with `sh:
            # /usr/dolby/data/.dvh/flashrom: No such file or directory` and
            # left the agent polling.
            stage.stage_tools(ctl, j.opt.flashrom)
            if a.what != "show" and facts.get("ble"):
                log.fail("BIOS Lock is on in hardware on this unit, so the "
                         "microcode cannot be written and a reboot will not "
                         "change that by itself - the lock has to be cleared "
                         "in NVRAM first.")
                log.info("run `dolby-liberace unlock %s` instead; it does the "
                         "microcode as part of the job." % host)
                return 1
            data, _ = stage.read_flash(ctl, j.st.file("ucode-read.bin"), label="ucode")
            log.step("what this BIOS carries")
            for d in mc.describe(data):
                u = d["update"]
                if u:
                    log.info("CPUID %#07x  revision %#06x  %s  %d bytes at %#09x"
                             % (u["sig"], u["rev"], u["date"], u["total"], d["offset"]))
                else:
                    log.warn("FIT entry %d points at %#010x, where there is no valid "
                             "update" % (d["entry"]["index"], d["entry"]["addr"]))
            if a.what == "show":
                if not a.keep_agent:
                    j.phase_finish(ctl)
                return 0
            facts = j.unlock_hardware(ctl, facts, "the microcode")
            ok = j.phase_microcode(ctl, facts)
            if not a.keep_agent:
                j.phase_finish(ctl, reboot=a.reboot is not False)
            return 0 if ok else 1
    except (job.JobError, cli.CliError) as e:
        log.fail(str(e))
        return 1


def cmd_diagnose(a):
    host = resolve_host(a)
    try:
        diagnose.run(host, cli.candidate_passwords(a.password, a.password_file),
                     watch=a.watch, dest=a.out, hub_log=a.syslog)
    except Exception as e:
        log.fail("%s: %s" % (e.__class__.__name__, e))
        return 1
    return 0


def cmd_probe(a):
    """Which way into this unit's browser works, on firmware we have not met."""
    host = resolve_host(a)
    try:
        probe.run(host, cli.candidate_passwords(a.password, a.password_file),
                  seconds=a.seconds, out=a.out, only=a.only,
                  fresh=getattr(a, "fresh", True))
    except Exception as e:
        log.fail("%s: %s" % (e.__class__.__name__, e))
        return 1
    return 0


def cmd_peek(a):
    """Read a unit's own files through its browser. No root, nothing executed."""
    host = resolve_host(a)
    try:
        got = peek.run(host, cli.candidate_passwords(a.password, a.password_file),
                       paths=a.path or None, cmdline=not a.no_cmdline,
                       find=not a.no_find)
    except Exception as e:
        log.fail("%s: %s" % (e.__class__.__name__, e))
        return 1
    return 0 if got else 1


def cmd_where(a):
    print("working files   %s" % state.data_root())
    print("backups         %s" % state.backups_dir())
    print("a debug log     %s" % state.logfile_path())
    print("staged files    %s" % blobs.root())
    return 0


def _half_written(a):
    """What this unit is in the middle of, out of its own state file.

    Read rather than assumed, and never allowed to raise: it runs on the path
    that already has one exception in hand.
    """
    try:
        host = getattr(a, "host", None)
        if not host:
            return None
        st = state.State(os.path.join(state.data_root(), "hubs"), host)
        return st.get("unsafe_to_restart")
    except Exception:
        return None


def build_parser():
    from .. import __version__
    p = argparse.ArgumentParser(
        prog="dolby-liberace",
        description="Unlock a Dolby Voice Hub over the network: find it, get root, "
                    "back up its BIOS, patch it and write it back.")
    p.add_argument("--version", action="version",
                   version="dolby-liberace %s" % __version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="find hubs on the network")
    s.add_argument("--subnet", help="a subnet to sweep, like 192.168.1.0/24")
    s.add_argument("--all-interfaces", action="store_true",
                   help="sweep every local subnet, not just the one the default route uses")
    s.add_argument("--debug", action="store_true")
    s.add_argument("--log", metavar="FILE")
    s.set_defaults(fn=cmd_scan)

    s = sub.add_parser("info", help="what a unit says about itself, no credentials")
    _add_common(s)
    s.set_defaults(fn=cmd_info)

    s = sub.add_parser("unlock", help="the whole thing")
    _add_common(s)
    s.add_argument("--yes", action="store_true", help="do not ask before writing")
    s.add_argument("--mode", choices=["auto", "nvram", "full"], default="auto",
                   help="auto picks the deepest fix this build can do (default)")
    s.add_argument("--no-microcode", dest="microcode", action="store_false",
                   help="leave the CPU microcode in the BIOS alone")
    s.add_argument("--writer", choices=["auto", "spi", "flashrom", "afu"], default="auto")
    s.add_argument("--no-write", action="store_true",
                   help="do everything up to the write, then stop")
    s.add_argument("--no-boot-order", dest="boot_order", action="store_false",
                   help="do not add a removable-media-first boot entry")
    s.add_argument("--reboot", dest="reboot", action="store_true", default=None)
    s.add_argument("--no-reboot", dest="reboot", action="store_false", default=None)
    s.add_argument("--keep-agent", action="store_true")
    s.add_argument("--keep-payload", action="store_true")
    s.add_argument("--syslog", action="store_true", help=SYSLOG_HELP)
    s.add_argument("--keep-cdp", action="store_true")
    s.add_argument("--fresh-payload", action="store_true",
                   help="ignore any agent already on the hub and land a new one")
    s.add_argument("--bring-python", dest="bring_python",
                   action="store_true",
                   help="send the Python this tool carries even if the unit has one of its own. A firmware with no interpreter gets it anyway; this is for proving that on a unit that does.")
    s.add_argument("--flag-path", dest="flag_path",
                   help="where this unit keeps the browser's switch file, if it "
                        "is not the usual place. `peek --find` reads it off the "
                        "unit; a wrong one looks exactly like a payload that "
                        "never runs")
    s.add_argument("--shape", choices=list(control.EVERY_SHAPE),
                   help="which way into the browser to use. A run uses the one "
                        "both working firmwares need; the others are for trying "
                        "a firmware nothing is known about, and a quoted one "
                        "stops a unit that does not strip quotes drawing at all")
    s.add_argument("--fetch", choices=list(control.FETCH_ORDER),
                   help="how the payload downloads from this computer. The "
                        "default tries every way in turn; naming one is for "
                        "finding out which of them a unit can do")
    s.add_argument("--serial", help="the unit's serial, if its certificate cannot be read")
    s.add_argument("--password", action="append", default=[],
                   help="a CLI password to try (repeatable)")
    s.add_argument("--password-file")
    s.add_argument("--wait", type=int, default=420)
    s.add_argument("--tries", type=int, default=3)
    s.add_argument("--port", type=int, default=8399)
    s.add_argument("--refresh", action="store_true", help="identify it again")
    s.set_defaults(fn=cmd_unlock)

    s = sub.add_parser("stockcheck", help="report how stock a unit is, writing nothing")
    _add_common(s)
    s.add_argument("--expect", choices=["stock", "fixed"],
                   help="exit non-zero unless the unit is in this state. Without "
                        "it either of them passes, which is no use as a check "
                        "after an unlock or a restore")
    s.add_argument("--keep-agent", action="store_true")
    s.add_argument("--password", action="append", default=[])
    s.add_argument("--password-file")
    s.add_argument("--port", type=int, default=8399)
    s.add_argument("--wait", type=int, default=420)
    s.add_argument("--syslog", action="store_true", help=SYSLOG_HELP)
    s.set_defaults(fn=cmd_stockcheck)

    s = sub.add_parser("restore", help="erase and write the BIOS region back to a reference")
    _add_common(s)
    s.add_argument("--any-reference", dest="any_reference", action="store_true",
                   help="write a reference even though its descriptor or GbE say it "
                        "came off a different unit. Refused by default, because that "
                        "is nearly always a mistyped path")
    s.add_argument("--reference", help="a 16 MB image; default is this unit's own backup")
    s.add_argument("--yes", action="store_true")
    s.add_argument("--no-reboot", dest="reboot", action="store_false", default=None)
    s.add_argument("--keep-agent", action="store_true")
    s.add_argument("--keep-payload", action="store_true",
                   help="leave the payload in place so the agent comes back by itself "
                        "after the reboot, which saves a shell session next time")
    s.add_argument("--password", action="append", default=[])
    s.add_argument("--password-file")
    s.add_argument("--port", type=int, default=8399)
    s.add_argument("--wait", type=int, default=420)
    s.add_argument("--syslog", action="store_true", help=SYSLOG_HELP)
    s.set_defaults(fn=cmd_restore)

    s = sub.add_parser("reboot", help="restart a unit; also clears its shell slots")
    _add_common(s)
    s.add_argument("--attempts", type=int, default=2,
                   help="how many times to try for a shell session (default 2)")
    s.add_argument("--no-agent", action="store_true",
                   help="do not look for a running agent first, go straight to the shell")
    s.add_argument("--password", action="append", default=[])
    s.add_argument("--password-file")
    s.add_argument("--port", type=int, default=8399)
    s.set_defaults(fn=cmd_reboot)

    s = sub.add_parser("ask", help="what a unit says about itself, no credentials, "
                                   "over its own control channel")
    _add_common(s)
    s.set_defaults(fn=cmd_ask)

    s = sub.add_parser("sh", help="run a command as root on the hub")
    s.add_argument("host")
    s.add_argument("command", nargs="+")
    s.add_argument("--syslog", action="store_true",
                   help="fold the unit's own log into this run, the same as "
                        "on `unlock`")
    s.add_argument("--timeout", type=int, default=120)
    s.add_argument("--keep-agent", action="store_true")
    s.add_argument("--debug", action="store_true")
    s.add_argument("--log", metavar="FILE")
    s.add_argument("--password", action="append", default=[])
    s.add_argument("--password-file")
    s.add_argument("--port", type=int, default=8399)
    s.add_argument("--wait", type=int, default=420)
    s.add_argument("--bring-python", dest="bring_python",
                   action="store_true",
                   help="send the Python this tool carries even if the unit has one of its own. A firmware with no interpreter gets it anyway; this is for proving that on a unit that does.")
    s.add_argument("--flag-path", dest="flag_path",
                   help="the same as on `unlock`: where this unit keeps the "
                        "browser's switch file, for a firmware that will not "
                        "say")
    s.set_defaults(fn=cmd_sh)

    s = sub.add_parser("bootorder", help="show or change which device boots first")
    s.add_argument("what", choices=["show", "usb-first", "put-back"])
    _add_common(s)
    s.add_argument("--keep-agent", action="store_true")
    s.add_argument("--password", action="append", default=[])
    s.add_argument("--password-file")
    s.add_argument("--port", type=int, default=8399)
    s.add_argument("--wait", type=int, default=420)
    s.set_defaults(fn=cmd_bootorder)

    s = sub.add_parser("board", help="read Boot Guard and the flash part from a unit")
    _add_common(s)
    s.add_argument("--keep-agent", action="store_true")
    s.add_argument("--syslog", action="store_true", help=SYSLOG_HELP)
    s.add_argument("--bring-python", dest="bring_python", action="store_true",
                   help="send the Python this tool carries even if the unit "
                        "has one of its own, which is how the helpers are "
                        "proven on a unit that does")
    s.add_argument("--password", action="append", default=[])
    s.add_argument("--password-file")
    s.add_argument("--port", type=int, default=8399)
    s.add_argument("--wait", type=int, default=420)
    s.set_defaults(fn=cmd_board)

    s = sub.add_parser("microcode", help="show or update the CPU microcode in the BIOS")
    s.add_argument("what", choices=["show", "update"])
    _add_common(s)
    s.add_argument("--yes", action="store_true")
    s.add_argument("--no-reboot", dest="reboot", action="store_false", default=None)
    s.add_argument("--keep-agent", action="store_true")
    s.add_argument("--password", action="append", default=[])
    s.add_argument("--password-file")
    s.add_argument("--port", type=int, default=8399)
    s.add_argument("--wait", type=int, default=420)
    s.set_defaults(fn=cmd_microcode)

    s = sub.add_parser("diagnose",
                       help="collect everything about a unit into one file to send on. "
                            "Writes nothing to the unit")
    s.add_argument("host", nargs="?")
    s.add_argument("--watch", type=int, default=60,
                   help="seconds to listen for anything coming back (0 to skip)")
    s.add_argument("--syslog", action="store_true", help=SYSLOG_HELP)
    s.add_argument("--out", help="where to write the file")
    s.add_argument("--debug", action="store_true")
    s.add_argument("--log", metavar="FILE")
    s.add_argument("--password", action="append")
    s.add_argument("--password-file")
    s.add_argument("--port", type=int, default=8399)
    s.set_defaults(fn=cmd_diagnose)

    s = sub.add_parser("probe",
                       help="ask a unit everything in one run: every way into "
                            "its browser, its own log out of its own CLI, its "
                            "own files, where it keeps the browser's switch "
                            "file and what it could download with. For "
                            "firmware the unlock cannot get root on. Writes "
                            "its report after every round and nothing to the "
                            "flash")
    s.add_argument("host", nargs="?")
    s.add_argument("--seconds", type=int, default=75,
                   help="how long to watch each way in (default 75)")
    s.add_argument("--only", help="just these ways in, comma separated: %s. A "
                                  "full run restarts the unit between rounds "
                                  "and takes an hour or more; "
                                  "`--only plain,renderer,subpath` is the "
                                  "twenty minutes that settles the most"
                                  % ",".join(n for n, _w, _y in probe.WAYS))
    s.add_argument("--out", help="where to write the report")
    s.add_argument("--no-fresh", dest="fresh", action="store_false",
                   help="do not restart the unit between rounds. Quicker, and "
                        "a round that follows one which broke the browser then "
                        "says nothing reliable")
    # Taken and ignored: this command always streams the unit's log, and the
    # obvious thing to type after reading about `--syslog` on `unlock` is this
    # with `--syslog` on it, which used to be a usage error.
    s.add_argument("--syslog", action="store_true",
                   help="accepted and unnecessary - the unit's log is always "
                        "folded into this one")
    s.add_argument("--debug", action="store_true")
    s.add_argument("--log", metavar="FILE")
    s.add_argument("--password", action="append", default=[])
    s.add_argument("--password-file")
    s.add_argument("--port", type=int, default=8399)
    s.set_defaults(fn=cmd_probe)

    s = sub.add_parser("peek",
                       help="read a unit's own files through its browser, with "
                            "no root and nothing executed on it. For firmware "
                            "the unlock cannot get into")
    s.add_argument("host", nargs="?")
    s.add_argument("path", nargs="*",
                   help="files or directories to read; a directory ends in /")
    s.add_argument("--no-cmdline", action="store_true",
                   help="skip working out what the browser was started with")
    s.add_argument("--no-find", action="store_true",
                   help="skip finding where the unit keeps its switch file")
    s.add_argument("--debug", action="store_true")
    s.add_argument("--log", metavar="FILE")
    s.add_argument("--password", action="append", default=[])
    s.add_argument("--password-file")
    s.add_argument("--port", type=int, default=8399)
    s.set_defaults(fn=cmd_peek)

    s = sub.add_parser("pull", help="copy a file off a unit through its "
                                    "browser, binary and all, with no root "
                                    "and nothing run on it")
    s.add_argument("host", nargs="?")
    s.add_argument("path", nargs="+",
                   help="absolute paths on the unit, for example "
                        "/usr/bin/wal-e")
    s.add_argument("--outdir", help="where to put them (default: beside this "
                                    "program)")
    s.add_argument("--debug", action="store_true")
    s.add_argument("--log", metavar="FILE")
    s.add_argument("--password", action="append", default=[])
    s.add_argument("--password-file")
    s.add_argument("--port", type=int, default=8399)
    s.set_defaults(fn=cmd_pull)

    s = sub.add_parser("where", help="print the folders this tool uses")
    s.set_defaults(fn=cmd_where)
    return p


def main(argv=None):
    a = build_parser().parse_args(argv)
    # The unit's own log is only worth collecting if there is a file to
    # collect it into, so asking for one turns the other on.
    if getattr(a, "syslog", False):
        a.debug = True
    if getattr(a, "debug", False):
        log.VERBOSE = True
    path = getattr(a, "log", None)
    if path or getattr(a, "debug", False):
        path = path or state.logfile_path()
        log.set_combined(log.open_log(path))
        log.info("dolby-liberace %s" % __import__("liberace").__version__)
        log.info("detailed log: %s" % path)
        log.info("it contains this unit's CLI password and power user key")
    try:
        return a.fn(a)
    except KeyboardInterrupt:
        log.warn("stopped")
        return 130
    except state.Busy as e:
        # not an error in the program, just two of them at once
        log.fail(str(e))
        return 1
    except Exception as e:
        # nothing should reach here, but a traceback is never a useful
        # answer for somebody holding a half-flashed appliance
        log.fail("%s: %s" % (e.__class__.__name__, e))
        # What the unit is really in the middle of, read rather than assumed.
        # This used to say "nothing is left half-done by this" to every
        # unexpected exception - including one out of the middle of the DXE
        # write, which is the one time it is false.
        half = _half_written(a)
        if half:
            log.fail("DO NOT RESTART THIS UNIT: %s" % half)
            log.warn("run the same command again - it writes what is missing "
                     "before anything else, from the copy it kept")
        else:
            log.info("nothing is left half-done by this: the tool verifies every byte "
                     "it writes before it reboots anything, and running it again carries "
                     "on from where it stopped")
        if getattr(a, "debug", False):
            import traceback
            log.debug(traceback.format_exc())
        return 1


if __name__ == "__main__":
    sys.exit(main())
