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
  * **the flash part**, from its JEDEC id, its density and its erase sizes.
    The patch offsets are the same whatever the part is, but a part that is
    not 16 MB is not this board, and an erase block that is not 4 KB would
    make every erase here take away more than it means to. Both are read
    from the part: the id with the controller's RDID cycle, the erase sizes
    out of the part's own SFDP table.
  * **the protected ranges** PR0-PR4 and the descriptor lock, which on this
    platform are empty and clear. A range covering the BIOS region drops
    every write cycle inside it and reports a plain failure, which is
    indistinguishable from the chipset refusing for any other reason - so it
    is read here and said out loud rather than discovered as "the write did
    not take".

usage: board.py check
"""
import os
import struct
import subprocess
import sys

MSR_BOOT_GUARD = 0x13A
MSR_SMM_FEATURE = 0x4E0

FLASH_SIZE = 16 * 1024 * 1024

# Enough of JEDEC's manufacturer list to name what is on these boards, and
# nothing more: an id this does not know is still printed, which is the point.
VENDORS = {
    0x01: "Spansion/Cypress", 0x0B: "XTX", 0x1C: "Eon", 0x1F: "Adesto",
    0x20: "Micron/ST", 0x37: "AMIC", 0x4A: "Esmt", 0x5E: "Zbit",
    0x68: "Boya", 0x85: "Puya", 0x8C: "Micron", 0x9D: "ISSI",
    0xA1: "Fudan", 0xBF: "SST", 0xC2: "Macronix", 0xC8: "GigaDevice",
    0xEF: "Winbond",
}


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
    except Exception as e:
        print("the SPI controller could not be reached: %s" % e)
        print("  FLASH unreadable")
        return 0

    part(s, hubspi)
    locks(s, hubspi)
    return 0


def part(s, hubspi):
    """What the flash part says it is, asked of the part."""
    try:
        jid = bytearray(s.jedec_id())
    except Exception as e:
        print("flash JEDEC id           could not be read: %s" % e)
        jid = None
    if jid:
        text = "".join("%02x" % x for x in jid)
        vendor = VENDORS.get(jid[0], "unknown vendor %#04x" % jid[0])
        size = 1 << jid[2] if 0x10 <= jid[2] <= 0x1C else None
        print("flash JEDEC id           %s  (%s%s)"
              % (" ".join("%02x" % x for x in jid), vendor,
                 "" if size is None else ", %d MiB" % (size >> 20)))
        print("  JEDEC %s" % text)
        if size is not None:
            print("  DENSITY %#x" % size)
            if size != FLASH_SIZE:
                print("flash size               %d MiB, NOT the 16 MiB this tool "
                      "is built for" % (size >> 20))

    sizes = erase_sizes(s)
    if sizes is None:
        # Sunrise Point's hardware sequencer issues a 4 KB block erase and
        # nothing else - flashrom hard-codes that for this generation - so a
        # part with no SFDP still erases in 4 KB here. Said as what it is:
        # the controller's behaviour, not a reading off the part.
        print("flash erase sizes        the part has no readable SFDP; the "
              "controller erases in 4 KB blocks on this chipset")
        print("  ERASEBLOCK %#x" % 0x1000)
        return
    print("flash erase sizes        %s  (from the part's own SFDP)"
          % ", ".join("%d KiB" % (n >> 10) for n in sizes))
    print("  ERASEBLOCK %#x" % min(sizes))
    if 0x1000 not in sizes:
        print("flash erase block        this part cannot erase 4 KB, and every "
              "erase here assumes it can")


def erase_sizes(s):
    """The erase sizes the part advertises, smallest first. None if no SFDP.

    SFDP's basic parameter table carries up to four erase types, each as an
    instruction byte and a size of 2**n bytes. Reading them is the part
    saying what it can do, which beats this tool assuming 4 KB because one
    unit's part did.
    """
    try:
        head = s.sfdp(0, 16)
    except Exception:
        return None
    try:
        # the first parameter header follows the 8-byte SFDP header: id,
        # minor, major, length in dwords, then a 24-bit table pointer
        length = head[11] * 4
        ptr = head[12] | (head[13] << 8) | (head[14] << 16)
        if not length or length > 256:
            return None
        n = min(length, 64)
        table = s.sfdp(ptr, n + ((-n) % 4))
    except Exception:
        return None
    out = set()
    # erase types 1-4 sit in dwords 8 and 9 of the table, two per dword as
    # (instruction, size exponent) - a zero exponent means unused
    for i in (29, 31, 33, 35):
        if i >= len(table):
            break
        exp = table[i - 1]
        if 8 <= exp <= 26:
            out.add(1 << exp)
    if not out and len(table) > 1:
        # dword 1 bits 1:0 say whether 4 KB erase is uniform, which is all
        # an older table carries
        if table[0] & 0x03 in (0x01, 0x03):
            out.add(0x1000)
    return sorted(out) or None


def locks(s, hubspi):
    """Whether anything stands between a write cycle and the BIOS region."""
    try:
        base, limit = s.bios_window()
        print("BIOS window              %#08x..%#08x" % (base, limit))
        print("  BIOSWINDOW %x:%x" % (base, limit))
    except Exception as e:
        print("BIOS window              could not be read: %s" % e)
        base = limit = None
    try:
        h = s.rd(hubspi.HSFSTS_CTL)
        print("HSFSTS_CTL               %#010x  FLOCKDN=%d FDV=%d"
              % (h, bool(h & hubspi.FLOCKDN), bool(h & hubspi.FDV)))
        print("  FLOCKDN %d" % bool(h & hubspi.FLOCKDN))
    except Exception as e:
        print("HSFSTS_CTL               could not be read: %s" % e)
    try:
        d = s.rd(hubspi.DLOCK)
        print("descriptor lock (DLOCK)  %#010x%s"
              % (d, "" if d else "  - nothing is locked"))
        print("  DESCLOCK %s" % ("on" if d else "off"))
    except Exception as e:
        print("descriptor lock          could not be read: %s" % e)
    try:
        fracc = s.rd(hubspi.FRACC)
        print("FRACC                    %#010x  read=%#04x write=%#04x"
              % (fracc, fracc & 0xFF, (fracc >> 8) & 0xFF))
    except Exception as e:
        print("FRACC                    could not be read: %s" % e)
    try:
        prs = s.protected_ranges()
    except Exception as e:
        print("protected ranges         could not be read: %s" % e)
        return
    if not prs:
        print("protected ranges         PR0-PR4 are all clear")
        print("  PROTECTED none")
        return
    covering = []
    for i, lo, hi, wp, rp in prs:
        print("protected range PR%d      %#08x..%#08x  write-protected=%d "
              "read-protected=%d" % (i, lo, hi, wp, rp))
        if wp and base is not None and lo <= limit and hi >= base:
            covering.append(i)
    print("  PROTECTED %s" % ",".join("PR%d" % i for i, _, _, _, _ in prs))
    if covering:
        print("  PROTECTEDBIOS %s" % ",".join("PR%d" % i for i in covering))
        print("protected ranges         %s cover the BIOS region, so every "
              "write cycle inside it is dropped whatever BIOS_CNTL says"
              % ", ".join("PR%d" % i for i in covering))


if __name__ == "__main__":
    sys.exit(main())
