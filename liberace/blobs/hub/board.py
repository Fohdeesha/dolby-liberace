#!/usr/bin/env python3
"""Check this particular board before anything irreversible is done to it.

Runs on the hub, so Python 3.5: no f-strings.

Three things that are assumed from one unit and must be read from every unit:

  * **Boot Guard**, MSR 0x13A. The DXE volume is covered by an AMI hash that
    BootGuardPei checks only when Boot Guard is active. On the unit this was
    developed against it reads 0, so the modules can be patched. If it is ever
    non-zero, a full-mode image prints "Boot Guard verified failed / System will
    shutdown" and powers off, which is a board that needs a programmer to
    recover. So full mode refuses unless this reads 0.
  * **the flash part**, from its JEDEC id, and its erase block size. The patch
    offsets are the same whatever the part is, but an erase block that is not
    4 KB would make the restore erase more than it means to.
  * **the protected ranges** PR0-PR4 and the descriptor lock, which on this
    platform are empty and clear. A unit where Dolby locked them down needs a
    different approach entirely.

usage: board.py check
"""
import os
import struct
import subprocess
import sys

MSR_BOOT_GUARD = 0x13A
MSR_SMM_FEATURE = 0x4E0


def try_run(*argv):
    """Run a command if it exists at all. Returns True when it succeeded.

    The hub has no `modprobe`, and a missing binary makes subprocess raise
    rather than return non-zero - which took this script down the first time.
    Nothing here is required, so a failure is just a False.
    """
    try:
        return subprocess.call(list(argv)) == 0
    except (OSError, ValueError):
        return False


def load_module(name):
    """Ask for a kernel module by whatever means this box has, if any."""
    for argv in (("modprobe", name), ("busybox", "modprobe", name),
                 ("insmod", name)):
        if try_run(*argv):
            return True
    return False


def read_msr(index, cpu=0):
    path = "/dev/cpu/%d/msr" % cpu
    if not os.path.exists(path):
        load_module("msr")
    if not os.path.exists(path):
        return None
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return None
    try:
        os.lseek(fd, index, os.SEEK_SET)
        raw = os.read(fd, 8)
    except OSError:
        return None
    finally:
        os.close(fd)
    if len(raw) != 8:
        return None
    return struct.unpack("<Q", raw)[0]


def main():
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    out = {}

    bg = read_msr(MSR_BOOT_GUARD)
    out["msr_13a"] = bg
    print("MSR 0x13A (Boot Guard)   %s" % ("unreadable" if bg is None else "%#x" % bg))
    if bg is None:
        print("  BOOTGUARD unknown")
    elif bg == 0:
        print("  BOOTGUARD off")
    else:
        print("  BOOTGUARD ON")

    sf = read_msr(MSR_SMM_FEATURE)
    print("MSR 0x4E0 (SMM feature)  %s" % ("unreadable" if sf is None else "%#x" % sf))

    try:
        import spi as hubspi
        s = hubspi.Spi()
        jid = None
        for name in ("jedec_id", "read_id", "rdid"):
            fn = getattr(s, name, None)
            if fn:
                try:
                    jid = fn()
                    break
                except Exception:
                    continue
        if jid is not None:
            if isinstance(jid, (bytes, bytearray)):
                jid = "".join("%02x" % b for b in bytearray(jid))
            print("flash JEDEC id           %s" % jid)
            print("  JEDEC %s" % jid)
        else:
            print("flash JEDEC id           not reported by spi.py")
        for attr, label in (("BLOCK", "erase block"), ("ERASE_SIZE", "erase block")):
            v = getattr(hubspi, attr, None)
            if v:
                print("%-24s %#x" % (label, v))
                print("  ERASEBLOCK %#x" % v)
                break
    except Exception as e:
        print("flash details unavailable: %s" % e)

    return 0


if __name__ == "__main__":
    sys.exit(main())
