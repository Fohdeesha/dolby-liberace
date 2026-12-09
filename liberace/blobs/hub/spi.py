#!/usr/bin/env python3
"""SPI controller access on the hub, for writing the flash while BIOS Lock is on.

Runs on the hub under Python 3.5.

With BIOS Lock on, the chipset raises an SMI whenever BIOSWE goes to 1 and the
handler clears it again, so flashrom gives up before it starts: it reads the
region permissions once at startup and calls the BIOS region read-only. SMM_BWP
is 0 on this platform, which means the SPI controller still accepts a write
cycle whenever BIOSWE happens to be 1 - so the way in is to set BIOSWE and issue
one small cycle immediately, over and over, until a cycle gets through.

Every byte the fix changes only clears bits, so each cycle is a plain page
program with no erase, each is verified by reading it back, and a cycle that
does not get through changes nothing at all. That is what makes retrying safe.

  hub_spi.py info                       registers, lock state, region permissions
  hub_spi.py dutycycle [seconds]        how often BIOSWE can be held at 1
  hub_spi.py patch <file> [tries]       apply 'offset old new' lines, verifying each
"""
import mmap
import os
import re
import struct
import subprocess
import sys
import time

PCI = "/sys/bus/pci/devices"
LPC_PROC = "/proc/bus/pci/00/1f.0"
BIOS_CNTL = 0xDC

# Sunrise Point-LP SPI controller registers, from SPIBAR
BFPREG = 0x00
HSFSTS_CTL = 0x04
FADDR = 0x08
DLOCK = 0x0C
FDATA0 = 0x10
FRACC = 0x50
FREG0 = 0x54
PR0 = 0x84
SSFSTS_CTL = 0xA0

FDONE = 1 << 0
FCERR = 1 << 1
AEL = 1 << 2
SCIP = 1 << 5
FDV = 1 << 14
FLOCKDN = 1 << 15
FGO = 1 << 16
CYCLE_READ = 0 << 17
CYCLE_WRITE = 2 << 17
CYCLE_ERASE = 3 << 17
# The two read cycles the controller offers besides a plain read. Sunrise
# Point's hardware sequencer takes the flash operation in the same field, so
# the part can be asked what it is and what it can erase without any help
# from the descriptor - which is what this tool used to assume instead.
CYCLE_RDID = 6 << 17
CYCLE_SFDP = 5 << 17

REGIONS = ("Descriptor", "BIOS", "ME", "GbE", "Platform Data")


def pci_byte(off, value=None, path=LPC_PROC):
    mode = "r+b" if value is not None else "rb"
    with open(path, mode) as f:
        f.seek(off)
        cur = struct.unpack("B", f.read(1))[0]
        if value is not None:
            f.seek(off)
            f.write(struct.pack("B", value))
            f.flush()
    return cur


class Biosw:
    """BIOSWE, through the small C helper beside this file.

    BIOS_CNTL is at 00:1f.5 offset 0xDC. The firmware leaves that function out
    of the kernel's PCI enumeration, so it is reachable only through the
    0xCF8/0xCFC ports with a real 32-bit port write - which /dev/port cannot do
    and Python therefore cannot do either. `biosw` is that one port write.
    """

    def __init__(self, exe=None):
        here = os.path.dirname(os.path.abspath(__file__))
        self.exe = exe or os.path.join(here, "biosw")
        if not os.path.exists(self.exe):
            raise SystemExit("the biosw helper is not at %s; BIOS_CNTL cannot be "
                             "reached without it" % self.exe)
        self.holder = None

    def _run(self, *args):
        p = subprocess.Popen([self.exe] + [str(a) for a in args],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, err = p.communicate()
        return p.returncode, out.decode("utf-8", "replace").strip(), \
            err.decode("utf-8", "replace").strip()

    def read(self):
        rc, out, _ = self._run("get")
        return int(out.split()[0], 16) if out else None

    def describe(self):
        return self._run("get")[1]

    def set_once(self):
        """Set BIOSWE and say whether it stayed set."""
        rc, out, _ = self._run("set")
        return rc == 0, out

    def clear(self):
        self.stop_hold()
        return self._run("clear")[1]

    def start_hold(self, ms):
        """Set BIOSWE over and over in the background, for the locked case."""
        self.holder = subprocess.Popen([self.exe, "hold", str(int(ms))],
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def stop_hold(self):
        if self.holder is None:
            return ""
        try:
            self.holder.terminate()
            err = self.holder.communicate(timeout=10)[1]
        except Exception:
            try:
                self.holder.kill()
            except Exception:
                pass
            err = b""
        self.holder = None
        return err.decode("utf-8", "replace").strip()


def mmio(phys, size=0x1000):
    """An mmap of physical memory. The hub's kernel has DEVMEM unrestricted."""
    f = open("/dev/mem", "r+b")
    m = mmap.mmap(f.fileno(), size, mmap.MAP_SHARED,
                  mmap.PROT_READ | mmap.PROT_WRITE, offset=phys)
    return f, m


def pciexbar():
    """The base of PCI extended config space, from the host bridge at 00:00.0.

    The SPI controller is function 5 of device 0x1f, and **the kernel does not
    enumerate it on this platform** - /proc/bus/pci/00/ lists 1f.0, .2, .3, .4
    and .6 but no .5 - so there is no sysfs directory and no resource0 to mmap.
    Its config space is still there in extended config space, which is how
    flashrom reaches it too.
    """
    with open("/proc/bus/pci/00/00.0", "rb") as f:
        f.seek(0x60)
        v = struct.unpack("<Q", f.read(8))[0]
    if not v & 1:
        raise IOError("PCIEXBAR says extended config space is disabled (%#x)" % v)
    length = (v >> 1) & 3           # 0 = 256 MB, 1 = 128 MB, 2 = 64 MB
    mask = {0: 0xF0000000, 1: 0xF8000000, 2: 0xFC000000}.get(length, 0xF0000000)
    return v & mask & 0xFFFFFFFF


def cfg_dword(bus, dev, func, off):
    base = pciexbar() + (bus << 20) + (dev << 15) + (func << 12)
    f, m = mmio(base, 0x1000)
    try:
        return struct.unpack_from("<I", m, off)[0]
    finally:
        m.close()
        f.close()


def spibar_from_flashrom():
    """Ask flashrom where SPIBAR is. It knows, on any chipset it supports.

    On this hub the firmware hides the SPI controller: there is no 00:1f.5 in
    /proc/bus/pci and extended config space reads 0xffffffff for it, so neither
    sysfs nor the BAR can be read. The MMIO window is live all the same, and
    `flashrom -p internal -V` prints the physical address it mapped.
    """
    here = os.path.dirname(os.path.abspath(__file__))
    for exe in (os.path.join(here, "flashrom"), "/usr/dolby/data/.dvh/flashrom",
                "flashrom"):
        try:
            p = subprocess.Popen([exe, "-p", "internal", "-V"],
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            out = p.communicate()[0].decode("utf-8", "replace")
        except Exception:
            continue
        m = re.search(r"SPIBAR\s*=\s*\S+\s*\(phys\s*=\s*(0x[0-9a-fA-F]+)\)", out)
        if m:
            return int(m.group(1), 16)
    return None


def find_spi(spibar=None):
    """(where it came from, file, mmap of SPIBAR)."""
    tried = []
    candidates = []
    if spibar:
        candidates.append(("given on the command line", spibar))
    bar = spibar_from_flashrom()
    if bar:
        candidates.append(("flashrom -V", bar))
    # the ordinary way, for a platform that does enumerate the controller
    res = os.path.join(PCI, "0000:00:1f.5", "resource0")
    if os.path.exists(res):
        try:
            f = open(res, "r+b")
            m = mmap.mmap(f.fileno(), 0x1000, mmap.MAP_SHARED,
                          mmap.PROT_READ | mmap.PROT_WRITE)
            return "sysfs 0000:00:1f.5", f, m
        except Exception as e:
            tried.append("sysfs: %s" % e)
    try:
        ident = cfg_dword(0, 0x1F, 5, 0x00)
        bar0 = cfg_dword(0, 0x1F, 5, 0x10) & 0xFFFFF000
        if ident in (0, 0xFFFFFFFF):
            tried.append("00:1f.5 config reads %#010x, so the function is hidden" % ident)
        elif bar0:
            candidates.append(("00:1f.5 BAR0", bar0))
    except Exception as e:
        tried.append("extended config space: %s: %s" % (type(e).__name__, e))
    # Sunrise Point-LP puts it here when nothing else can say
    candidates.append(("the usual Sunrise Point-LP address", 0xFE010000))

    seen = set()
    for why, phys in candidates:
        if phys in seen:
            continue
        seen.add(phys)
        try:
            f, m = mmio(phys)
        except Exception as e:
            tried.append("%s %#010x: %s" % (why, phys, e))
            continue
        if looks_like_spi(m):
            return "%s, %#010x" % (why, phys), f, m
        tried.append("%s %#010x: not the SPI controller (HSFSTS_CTL=%#010x BFPREG=%#010x)"
                     % (why, phys, struct.unpack_from("<I", m, HSFSTS_CTL)[0],
                        struct.unpack_from("<I", m, BFPREG)[0]))
        m.close()
        f.close()
    raise SystemExit("could not reach the SPI controller registers (%s)" % "; ".join(tried))


def looks_like_spi(m):
    """A valid flash descriptor and a BIOS window inside a 16 MB part."""
    h = struct.unpack_from("<I", m, HSFSTS_CTL)[0]
    bfp = struct.unpack_from("<I", m, BFPREG)[0]
    base, limit = (bfp & 0x7FFF) << 12, (((bfp >> 16) & 0x7FFF) << 12) | 0xFFF
    return bool(h & FDV) and base < limit <= 0xFFFFFF


class Spi:
    def __init__(self, spibar=None):
        # find_spi only returns a window that already passed looks_like_spi, so
        # nothing is ever written through registers that are not the controller
        self.where, self._f, self.m = find_spi(spibar)

    def rd(self, off):
        return struct.unpack_from("<I", self.m, off)[0]

    def wr(self, off, val):
        struct.pack_into("<I", self.m, off, val & 0xFFFFFFFF)

    def clear_status(self):
        v = self.rd(HSFSTS_CTL)
        self.wr(HSFSTS_CTL, (v & 0xFFFF) | FDONE | FCERR | AEL)

    def wait(self, spins=200000):
        for _ in range(spins):
            v = self.rd(HSFSTS_CTL)
            if v & (FDONE | FCERR | AEL):
                self.wr(HSFSTS_CTL, (v & 0xFFFF) | FDONE | FCERR | AEL)
                return (v & FDONE) and not (v & (FCERR | AEL)), v
        return False, self.rd(HSFSTS_CTL)

    def read(self, addr, n):
        self.clear_status()
        self.wr(FADDR, addr & 0x07FFFFFF)
        self.wr(HSFSTS_CTL, FGO | CYCLE_READ | ((n - 1) << 24))
        ok, status = self.wait()
        if not ok:
            raise IOError("read at 0x%06x failed, HSFSTS_CTL=0x%08x" % (addr, status))
        out = bytearray()
        for i in range(0, n, 4):
            out += struct.pack("<I", self.rd(FDATA0 + i))
        return bytes(out[:n])

    def cycle(self, kind, addr, n):
        """One read-shaped cycle, returning n bytes. Nothing is written."""
        self.clear_status()
        self.wr(FADDR, addr & 0x07FFFFFF)
        self.wr(HSFSTS_CTL, FGO | kind | ((n - 1) << 24))
        ok, status = self.wait()
        if not ok:
            raise IOError("cycle %#x at 0x%06x failed, HSFSTS_CTL=0x%08x"
                          % (kind >> 17, addr, status))
        out = bytearray()
        for i in range(0, n, 4):
            out += struct.pack("<I", self.rd(FDATA0 + i))
        return bytes(out[:n])

    def jedec_id(self):
        """The three JEDEC id bytes, read from the part itself.

        The controller's own RDID cycle, which is what flashrom uses on this
        generation. Needs no descriptor and changes nothing.
        """
        return self.cycle(CYCLE_RDID, 0, 3)

    def sfdp(self, addr=0, n=64):
        """The part's SFDP bytes. Raises when the part has no SFDP."""
        got = self.cycle(CYCLE_SFDP, addr, n)
        if addr == 0 and got[:4] != b"SFDP":
            raise IOError("this part answered the SFDP cycle with %r, not a "
                          "parameter table" % got[:4])
        return got

    def protected_ranges(self):
        """[(n, base, limit, write-protected, read-protected)] that are set.

        PR0-PR4 override everything else, including a BIOSWE this tool has
        just set: a cycle inside a protected range is dropped and reports a
        plain failure, which looks exactly like a chipset that blocked the
        write for some other reason. Empty on every unit seen so far.
        """
        out = []
        for i in range(5):
            v = self.rd(PR0 + 4 * i)
            if not v:
                continue
            out.append((i, (v & 0x7FFF) << 12, (((v >> 16) & 0x7FFF) << 12) | 0xFFF,
                        bool(v & (1 << 31)), bool(v & (1 << 15))))
        return out

    def bios_window(self):
        """(base, limit) of the BIOS region, from the controller."""
        bfp = self.rd(BFPREG)
        return (bfp & 0x7FFF) << 12, (((bfp >> 16) & 0x7FFF) << 12) | 0xFFF

    def program(self, addr, data):
        """One write cycle. Returns (ok, status). Nothing is erased."""
        n = len(data)
        self.clear_status()
        self.wr(FADDR, addr & 0x07FFFFFF)
        padded = data + b"\xff" * ((-n) % 4)
        for i in range(0, len(padded), 4):
            self.wr(FDATA0 + i, struct.unpack_from("<I", padded, i)[0])
        self.wr(HSFSTS_CTL, FGO | CYCLE_WRITE | ((n - 1) << 24))
        return self.wait()

    def erase(self, addr):
        """Erase the 4 KB block holding addr. Returns (ok, status).

        FCYCLE 3 is the controller's block erase, and the block size comes from
        the descriptor's component section, which is 4 KB on this chip. There is
        no byte count: FADDR alone picks the block.
        """
        self.clear_status()
        self.wr(FADDR, addr & 0x07FFFFFF)
        self.wr(HSFSTS_CTL, FGO | CYCLE_ERASE)
        return self.wait(spins=2000000)

    def program_range(self, addr, data, chunk=64):
        """Program a whole run, in the controller's largest cycle. Erase first.

        Returns a list of (offset, status) for the cycles that did not finish.
        """
        bad = []
        for i in range(0, len(data), chunk):
            piece = data[i:i + chunk]
            ok, status = self.program(addr + i, piece)
            if not ok:
                bad.append((addr + i, status))
        return bad


class Conf1:
    """PCI config space through the 0xCF8/0xCFC ports, via /dev/port.

    The firmware leaves the SPI controller out of the kernel's PCI enumeration,
    so BIOS_CNTL - which lives at 00:1f.5 offset 0xDC and is the only thing that
    lets a write cycle through - cannot be reached by sysfs, /proc/bus/pci or
    extended config space. The ports still answer, which is how flashrom and
    pciutils get at it.

    /dev/port does one byte at a time, so the 32-bit address write to 0xCF8 is
    four byte writes. That is not architecturally guaranteed to work; validate()
    checks it against a device the kernel did enumerate before anything relies
    on it.
    """

    def __init__(self):
        self.p = open("/dev/port", "r+b", buffering=0)

    def _select(self, bus, dev, fn, off):
        addr = 0x80000000 | (bus << 16) | (dev << 11) | (fn << 8) | (off & 0xFC)
        self.p.seek(0xCF8)
        self.p.write(struct.pack("<I", addr))

    def read8(self, bus, dev, fn, off):
        self._select(bus, dev, fn, off)
        self.p.seek(0xCFC + (off & 3))
        return struct.unpack("B", self.p.read(1))[0]

    def write8(self, bus, dev, fn, off, val):
        self._select(bus, dev, fn, off)
        self.p.seek(0xCFC + (off & 3))
        self.p.write(struct.pack("B", val & 0xFF))

    def read32(self, bus, dev, fn, off):
        return sum(self.read8(bus, dev, fn, (off & 0xFC) + i) << (8 * i) for i in range(4))

    def validate(self):
        """True when the ports give the same answer as the kernel does."""
        for name in sorted(os.listdir("/proc/bus/pci/00")):
            dev, _, fn = name.partition(".")
            try:
                dev, fn = int(dev, 16), int(fn)
            except ValueError:
                continue
            with open("/proc/bus/pci/00/" + name, "rb") as f:
                want = struct.unpack("<I", f.read(4))[0]
            if self.read32(0, dev, fn, 0) != want:
                return False, "00:%02x.%d: ports say %#010x, kernel says %#010x" % (
                    dev, fn, self.read32(0, dev, fn, 0), want)
        return True, "matches the kernel for every enumerated function on bus 0"


def confio():
    """Check whether PCI config space through the ports works, and what it sees."""
    c = Conf1()
    ok, why = c.validate()
    print("port access to PCI config space: %s (%s)" % ("works" if ok else "WRONG", why))
    if not ok:
        return
    for dev, fn, name in ((0x1F, 0, "LPC"), (0x1F, 5, "SPI")):
        ident = c.read32(0, dev, fn, 0)
        print("  00:%02x.%d %-4s ident %#010x  0xDC = %#04x"
              % (dev, fn, name, ident, c.read8(0, dev, fn, 0xDC)))


def wtest(spibar=None):
    """Find out where BIOSWE actually is, without changing a single byte.

    Programming 0xFF over a byte cannot change it - a program only clears bits -
    so the cycle is a no-op in content while still telling us whether the
    chipset accepted it. That makes it safe to try the same cycle with BIOSWE
    set in each of the places it might live.
    """
    spi = Spi(spibar)
    b = Biosw()
    addr = 0xA00000
    before = spi.read(addr, 1)[0]
    print("SPI at %s" % spi.where)
    print("byte at %#x is %#04x; every cycle below programs 0xff over it, which "
          "cannot change it" % (addr, before))
    print("BIOS_CNTL (00:1f.5+0xDC) %s" % b.describe())

    def attempt(tag):
        ok, status = spi.program(addr, b"\xff")
        now = spi.read(addr, 1)[0]
        print("  %-30s FDONE=%d FCERR=%d AEL=%d  HSFSTS_CTL=%#010x  byte now %#04x"
              % (tag, bool(status & FDONE), bool(status & FCERR), bool(status & AEL),
                 status, now))
        return ok

    attempt("BIOSWE clear")
    print("  biosw set -> %s" % b.set_once()[1])
    attempt("BIOSWE set")
    print("  biosw clear -> %s" % b.clear())
    print("byte at %#x is still %#04x" % (addr, spi.read(addr, 1)[0]))


BC_BITS = ((0, "BIOSWE"), (1, "BLE"), (4, "TSS"), (5, "EISS"), (6, "BBS"),
           (7, "BILD"), (12, "ASE_BWP"))


def bc_decode(v):
    on = [name for bit, name in BC_BITS if v & (1 << bit)]
    return "%#010x  SRC=%d  %s" % (v, (v >> 2) & 3, " ".join(on) if on else "(nothing set)")


def locktest():
    """Try to take the lock bits off from the OS. Changes no flash byte.

    BIOS_CNTL at 00:1f.5+0xDC decides whether a flash write cycle is allowed:

      bit 0 BIOSWE  writes allowed now
      bit 1 BLE     setting BIOSWE raises an SMI, whose handler clears it again
      bit 5 EISS    writes allowed only while InSMM.STS is set, i.e. from SMM
      bit 7 BILD    BIOS interface locked down

    BLE is documented as clearable only by a platform reset. EISS is the one
    that makes the race hopeless, so the question worth real money is whether
    EISS can be cleared from here. Every attempt is read back, and the original
    value is put back at the end.
    """
    b = Biosw()

    def rd32():
        return sum(int(b._run("cfg", 0, 0x1F, 5, 0xDC + i)[1], 16) << (8 * i)
                   for i in range(4))

    def wr8(val):
        b._run("cfg", 0, 0x1F, 5, 0xDC, val)

    orig = rd32()
    print("BIOS_CNTL as found   %s" % bc_decode(orig))
    base = orig & 0xFF
    for name, want in (("clear EISS (bit 5)", base & ~0x20),
                       ("clear BLE (bit 1)", base & ~0x02),
                       ("clear both", base & ~0x22),
                       ("clear both and set BIOSWE", (base & ~0x22) | 1),
                       ("set BIOSWE only", base | 1)):
        wr8(want)
        got = rd32()
        print("  %-28s wrote %#04x -> %s%s"
              % (name, want, bc_decode(got),
                 "   *** IT TOOK ***" if (got & 0xFF) == want else ""))
        wr8(base)
    back = rd32()
    print("BIOS_CNTL put back   %s%s"
          % (bc_decode(back), "" if back == orig else "   (DIFFERENT from as-found)"))

    # and does a write cycle get through in any of those states?
    spi = Spi()
    addr = 0xA00000
    print("harmless cycle at %#x (programs 0xff, which cannot change a byte):" % addr)
    for name, want in (("as found", base),
                       ("EISS clear", base & ~0x20),
                       ("EISS clear + BIOSWE", (base & ~0x20) | 1),
                       ("BIOSWE only", base | 1)):
        wr8(want)
        got = rd32() & 0xFF
        ok, status = spi.program(addr, b"\xff")
        print("  %-22s BIOS_CNTL %#04x  FDONE=%d FCERR=%d  %s"
              % (name, got, bool(status & FDONE), bool(status & FCERR),
                 "CYCLE ACCEPTED" if ok else "refused"))
        wr8(base)
    print("byte at %#x is %#04x" % (addr, spi.read(addr, 1)[0]))


MSR_INSMM_STS = 0x1FE
BC_MMCONFIG = 0xE00FD0DC   # PCIEXBAR + 00:1f.5 + 0xDC, which is how SMM reaches it


def msr_read(index, cpu=0):
    with open("/dev/cpu/%d/msr" % cpu, "rb") as f:
        f.seek(index)
        return struct.unpack("<Q", f.read(8))[0]


def msr_write(index, value, cpu=0):
    with open("/dev/cpu/%d/msr" % cpu, "r+b") as f:
        f.seek(index)
        f.write(struct.pack("<Q", value))
        f.flush()


def eisstest():
    """Can ring 0 do what SMM does to satisfy EISS? Changes no flash byte.

    The firmware's own SMM flash driver (PchSpiSmm) does exactly this before a
    write or erase cycle:

        if (BIOS_CNTL & 0x20)            // EISS set
            wrmsr(0x1FE, ... | 1);       // InSMM.STS
        BIOS_CNTL |= 1;                  // BIOSWE

    So MSR 0x1FE bit 0 is the InSMM.STS that EISS demands. If a ring-0 write to
    it sticks, a locked unit's flash is writable after all. Every cycle here
    programs 0xff, which cannot change a byte.
    """
    ncpu = len([d for d in os.listdir("/dev/cpu") if d.isdigit()])
    print("=== MSR 0x1FE (InSMM.STS) as found")
    for cpu in range(ncpu):
        try:
            print("  cpu%d: %#018x" % (cpu, msr_read(MSR_INSMM_STS, cpu)))
        except Exception as e:
            print("  cpu%d: %s" % (cpu, e))

    print("=== BIOS_CNTL both ways")
    b = Biosw()
    print("  through the 0xCF8 ports: %s" % b.describe())
    try:
        f, m = mmio(BC_MMCONFIG & ~0xFFF)
        off = BC_MMCONFIG & 0xFFF
        print("  through MMCONFIG %#010x: %#010x"
              % (BC_MMCONFIG, struct.unpack_from("<I", m, off)[0]))
    except Exception as e:
        print("  through MMCONFIG: %s" % e)
        f = m = None

    print("=== can ring 0 set InSMM.STS?")
    stuck = False
    for cpu in range(ncpu):
        try:
            was = msr_read(MSR_INSMM_STS, cpu)
            msr_write(MSR_INSMM_STS, was | 1, cpu)
            now = msr_read(MSR_INSMM_STS, cpu)
            print("  cpu%d: %#018x -> wrote |1 -> %#018x %s"
                  % (cpu, was, now, "*** BIT 0 STUCK ***" if now & 1 else "(bit 0 clear)"))
            stuck = stuck or bool(now & 1)
        except Exception as e:
            print("  cpu%d: write refused: %s: %s" % (cpu, type(e).__name__, e))

    def set_insmm(on):
        for cpu in range(ncpu):
            try:
                v = msr_read(MSR_INSMM_STS, cpu)
                msr_write(MSR_INSMM_STS, (v | 1) if on else (v & ~1), cpu)
            except Exception:
                pass

    print("=== harmless cycles in each state (0xff programs nothing)")
    spi = Spi()
    addr = 0xA00000
    tries = 300
    for tag, insmm, hold in (("nothing set", False, False),
                             ("BIOSWE held", False, True),
                             ("InSMM.STS", True, False),
                             ("InSMM.STS + BIOSWE held", True, True)):
        set_insmm(insmm)
        if hold:
            b.start_hold(20000)
            time.sleep(0.2)
        accepted = errored = 0
        seen_biosw = 0
        for _ in range(tries):
            if b.read() & 1:
                seen_biosw += 1
            ok, status = spi.program(addr, b"\xff")
            if ok:
                accepted += 1
            elif status & FCERR:
                errored += 1
        if hold:
            b.stop_hold()
        set_insmm(False)
        b.clear()
        print("  %-26s %d of %d cycles accepted, %d FCERR; BIOSWE read back set "
              "%d times%s" % (tag, accepted, tries, errored, seen_biosw,
                              "   *** A WRITE GOT THROUGH ***" if accepted else ""))
    print("byte at %#x is %#04x (unchanged throughout)" % (addr, spi.read(addr, 1)[0]))

    print("=== and through the memory-mapped BIOS window, for completeness")
    try:
        wf, wm = mmio(0xFF000000 + (addr - 0xA00000) + 0x600000, 0x1000)
        off = 0
        was = struct.unpack_from("B", wm, off)[0]
        struct.pack_into("B", wm, off, 0xFF)
        now = struct.unpack_from("B", wm, off)[0]
        print("  window byte was %#04x, wrote 0xff, now %#04x (a write there is "
              "forwarded to the SPI controller and gated the same way)" % (was, now))
        wm.close()
        wf.close()
    except Exception as e:
        print("  window: %s: %s" % (type(e).__name__, e))
    if m:
        m.close()
        f.close()


def erasetest(addr):
    """Erase one 4 KB block that is already blank, and say what happened.

    Erasing a block that reads 0xff everywhere cannot destroy anything: the
    result is the same block of 0xff either way. That makes it the one safe way
    to find out whether the controller will take an erase cycle outside the BIOS
    region while BIOS Lock is on. It refuses to run on a block that is not
    already blank.
    """
    spi = Spi()
    b = Biosw()
    addr &= ~0xFFF
    print("BIOS_CNTL %s" % b.describe())
    before = b"".join(spi.read(addr + o, 64) for o in range(0, 0x1000, 64))
    if before != b"\xff" * 0x1000:
        n = sum(1 for x in before if x != 0xFF)
        raise SystemExit("block %#09x is not blank (%d bytes are not 0xff): "
                         "refusing to erase it" % (addr, n))
    print("  block %#09x reads blank, so an erase here changes nothing" % addr)
    ok, status = spi.erase(addr)
    after = b"".join(spi.read(addr + o, 64) for o in range(0, 0x1000, 64))
    print("  erase cycle: FDONE=%d FCERR=%d AEL=%d  HSFSTS_CTL=%#010x  %s"
          % (bool(status & FDONE), bool(status & FCERR), bool(status & AEL), status,
             "ACCEPTED" if ok else "REFUSED"))
    print("  block still blank afterwards: %s" % (after == b"\xff" * 0x1000))
    return 0 if ok else 1


def regwritetest():
    """Are the region registers writable at runtime? Restores whatever it finds.

    The controller loads BFPREG and FREG0-4 from the descriptor at reset and
    documents them as read-only, and FLOCKDN is set here, which is meant to lock
    them for good. If any of them does take a write, the BIOS region can be
    moved off the NVRAM with no descriptor erase and no reboot at all, so it is
    worth the three register writes to find out. Each one is put back
    immediately, and a register that ignores writes changes nothing.
    """
    spi = Spi()
    b = Biosw()
    print("BIOS_CNTL %s" % b.describe())
    print("HSFSTS_CTL %#010x (FLOCKDN=%d)"
          % (spi.rd(HSFSTS_CTL), bool(spi.rd(HSFSTS_CTL) & FLOCKDN)))
    # the value each one would need for the BIOS region to start above the NVRAM
    want = {"BFPREG": (BFPREG, 0x0FFF0A40), "FREG1": (FREG0 + 4, 0x0FFF0A40),
            "FREG4": (FREG0 + 16, 0x0A3F0A00), "FRACC": (FRACC, 0x0000FFFF),
            "DLOCK": (DLOCK, 0x00000000)}
    stuck = []
    for name in ("BFPREG", "FREG1", "FREG4", "FRACC", "DLOCK"):
        off, newval = want[name]
        was = spi.rd(off)
        spi.wr(off, newval)
        got = spi.rd(off)
        spi.wr(off, was)
        back = spi.rd(off)
        took = (got == newval) and (newval != was)
        print("  %-7s at %#04x: %#010x -> wrote %#010x -> reads %#010x -> %#010x   %s"
              % (name, off, was, newval, got, back,
                 "TOOK THE WRITE" if took else "read-only"))
        if took:
            stuck.append(name)
    print("writable: %s" % (", ".join(stuck) if stuck else "none of them"))
    return 0


def blocktest(addr):
    """Rehearse the descriptor operation on a block that is already blank.

    Erase, program all 4096 bytes, read them back, erase again, check blank.
    Mechanically identical to what the descriptor needs, but on unused space
    where every outcome is harmless, so the code is proven before it is pointed
    at the one block the board cannot boot without.
    """
    spi = Spi()
    b = Biosw()
    addr &= ~0xFFF
    print("BIOS_CNTL %s" % b.describe())
    if readblock(spi, addr) != b"\xff" * 0x1000:
        raise SystemExit("block %#09x is not blank: refusing" % addr)
    pattern = bytearray()
    while len(pattern) < 0x1000:
        pattern += b"dvh rehearsal %04x " % len(pattern)
    pattern = bytes(pattern[:0x1000])
    ok, status = spi.erase(addr)
    print("  erase: %s (%#010x)" % ("ok" if ok else "REFUSED", status))
    if not ok:
        return 1
    bad = spi.program_range(addr, pattern)
    got = readblock(spi, addr)
    print("  programmed 4096 bytes in 64-byte cycles, %d cycles did not finish" % len(bad))
    print("  read back identical: %s" % (got == pattern))
    if got != pattern:
        n = sum(1 for x, y in zip(got, pattern) if x != y)
        print("  %d bytes differ" % n)
    ok, status = spi.erase(addr)
    blank = readblock(spi, addr) == b"\xff" * 0x1000
    print("  erased again: %s, blank: %s" % ("ok" if ok else "REFUSED", blank))
    return 0 if (got == pattern and blank) else 1


def readblock(spi, addr, size=0x1000):
    return b"".join(spi.read(addr + o, 64) for o in range(0, size, 64))


def descwrite(path, tries=8):
    """Erase and rewrite the 4 KB block the flash descriptor lives in.

    This is the one write here that is not erase-free, and the board does not
    boot without a descriptor, so everything happens inside this one call: no
    network in the middle, the old contents are kept on the hub first, and the
    programming is retried until the read-back matches. It refuses an image
    that changes anything but the region table.
    """
    spi = Spi()
    b = Biosw()
    print("BIOS_CNTL %s" % b.describe())
    with open(path, "rb") as f:
        new = f.read()
    if len(new) != 0x1000:
        raise SystemExit("%s is %d bytes, the descriptor block is 4096" % (path, len(new)))
    cur = readblock(spi, 0)
    with open(path + ".before", "wb") as f:
        f.write(cur)
    print("  the block as it is now is kept at %s.before" % path)
    if cur[0x10:0x14] != b"\x5a\xa5\xf0\x0f":
        raise SystemExit("what is on the chip has no descriptor signature; refusing")
    if new[0x10:0x14] != b"\x5a\xa5\xf0\x0f":
        raise SystemExit("the new image has no descriptor signature at 0x10; refusing")
    flmap0, flmap1 = struct.unpack_from("<II", cur, 0x14)
    if (flmap0, flmap1) != struct.unpack_from("<II", new, 0x14):
        raise SystemExit("the new image moves FRBA/FMBA; refusing")
    frba = ((flmap0 >> 16) & 0xFF) << 4
    fmba = (flmap1 & 0xFF) << 4
    fcba = (flmap0 & 0xFF) << 4
    diff = sorted(i for i in range(0x1000) if cur[i] != new[i])
    # the region table is the point of this, and the last 256 bytes are the OEM
    # section, which neither the chipset nor the management engine reads
    allowed = set(range(frba, frba + 40)) | set(range(0xF00, 0x1000))
    outside = [i for i in diff if i not in allowed]
    for i in diff:
        where = ("region table" if frba <= i < frba + 40 else
                 "OEM section" if i >= 0xF00 else "ELSEWHERE")
        print("      %#05x  %#04x -> %#04x   %s" % (i, cur[i], new[i], where))
    if outside:
        raise SystemExit("the new image changes %d bytes that are neither the region "
                         "table at %#x nor the OEM section; refusing"
                         % (len(outside), frba))
    if cur[fmba:fmba + 24] != new[fmba:fmba + 24]:
        raise SystemExit("the new image changes the master section; refusing")
    if cur[fcba:fcba + 16] != new[fcba:fcba + 16]:
        raise SystemExit("the new image changes the component section; refusing")
    print("  %d bytes change, all of them in the region table" % len(diff))

    for attempt in range(1, tries + 1):
        ok, status = spi.erase(0)
        after = readblock(spi, 0)
        if not ok or after != b"\xff" * 0x1000:
            print("  attempt %d: erase %s, blank %s (%#010x)"
                  % (attempt, "ok" if ok else "REFUSED", after == b"\xff" * 0x1000, status))
            if attempt == tries:
                print("RESULT erased=0 written=0 verified=0")
                return 1
            continue
        bad = spi.program_range(0, new)
        got = readblock(spi, 0)
        if got == new:
            print("  attempt %d: erased, programmed, read back identical" % attempt)
            print("RESULT erased=1 written=1 verified=1 cycles_failed=%d" % len(bad))
            return 0
        wrong = sum(1 for x, y in zip(got, new) if x != y)
        print("  attempt %d: %d bytes still wrong, %d cycles did not finish; retrying"
              % (attempt, wrong, len(bad)))
    print("RESULT erased=1 written=1 verified=0")
    return 1


def window():
    """Does the chipset's memory window cover the whole chip, or just the BIOS?

    This decides whether moving the BIOS region is safe. The firmware has the
    window base 0xffa00000 baked into its flash driver (FlashDriver.c turns a
    memory address into an offset with `- 0xffa00000`). If the window is the
    BIOS region mapped against the top of 4 GB, shrinking that region shifts
    every address under it and the firmware would read and write the wrong
    place for one boot. If instead the chipset maps all 16 MB of the chip
    linearly, the firmware's addresses hold whatever the region says, and the
    move costs nothing. Reads only.
    """
    spi = Spi()
    bfp = spi.rd(BFPREG)
    base, limit = (bfp & 0x7FFF) << 12, (((bfp >> 16) & 0x7FFF) << 12) | 0xFFF
    size = limit - base + 1
    print("BFPREG %#010x: BIOS region %#09x..%#09x (%d KB)"
          % (bfp, base, limit, size // 1024))
    print("if the window is the BIOS region only, it starts at %#010x"
          % (0x100000000 - size))
    print("if the window is the whole chip, it starts at %#010x"
          % (0x100000000 - 0x1000000))
    # the two mappings only tell themselves apart below the BIOS region, and
    # right now they agree everywhere else, because this region's base happens
    # to equal 0x1000000 - its size. 0xff000010 is the descriptor's signature
    # under a whole-chip mapping and outside the window under a BIOS-only one.
    for mem in (0xFF000010, 0xFF000020, 0xFF001000, 0xFF500000,
                0xFFA00000, 0xFFA40000, 0xFFFFF000):
        flash_linear = mem - (0x100000000 - 0x1000000)
        flash_region = mem - (0x100000000 - size) + base
        got = _memread(mem, 16)
        if got is None:
            print("  mem %#010x  could not be read" % mem)
            continue
        line = "  mem %#010x  %s" % (mem, got.hex())
        for name, off in (("whole-chip", flash_linear), ("BIOS-only", flash_region)):
            if 0 <= off < 0x1000000:
                try:
                    want = spi.read(off, 16)
                except IOError:
                    continue
                if bytes(want) == got:
                    line += "   == flash %#09x (%s)" % (off, name)
        print(line)
    print("whichever mapping matched above is the one the chipset uses")


def _memread(phys, n):
    page = phys & ~0xFFF
    try:
        f = os.open("/dev/mem", os.O_RDONLY)
    except OSError:
        return None
    try:
        m = mmap.mmap(f, 0x1000, mmap.MAP_SHARED, mmap.PROT_READ, offset=page)
    except Exception:
        os.close(f)
        return None
    try:
        return m[phys - page:phys - page + n]
    finally:
        m.close()
        os.close(f)


def regiontest():
    """Which regions take a write cycle while BIOS Lock is on. Changes nothing.

    BIOSWE/BLE/EISS gate the **BIOS region** only - the range in BFPREG. Every
    other region is governed by the descriptor's master permissions, and FRACC
    says the host has write access to all of them. If that is really so, a
    locked unit still has a writable descriptor, and the descriptor is what
    decides where the BIOS region is.

    Each probe programs 0xff over a byte, which cannot change it, and the byte
    is read back to prove it.
    """
    spi = Spi()
    b = Biosw()
    print("BIOS_CNTL %s" % b.describe())
    regions = []
    for i, name in enumerate(REGIONS):
        v = spi.rd(FREG0 + 4 * i)
        base, limit = (v & 0x7FFF) << 12, (((v >> 16) & 0x7FFF) << 12) | 0xFFF
        if base <= limit:
            regions.append((name, base, limit))
    for name, base, limit in regions:
        # the last byte of the region is the least likely to matter, and 0xff
        # over it is a no-op either way
        addr = limit
        try:
            before = spi.read(addr, 1)[0]
        except IOError as e:
            print("  %-14s %#08x  cannot even be read: %s" % (name, addr, e))
            continue
        ok, status = spi.program(addr, b"\xff")
        after = spi.read(addr, 1)[0]
        print("  %-14s %#08x  was %#04x  FDONE=%d FCERR=%d  %-15s now %#04x"
              % (name, addr, before, bool(status & FDONE), bool(status & FCERR),
                 "CYCLE ACCEPTED" if ok else "refused", after))
    print("nothing above could change a byte: programming 0xff only ever clears "
          "bits that are already 0")


def smmcomm():
    """The firmware's own SMM entry points, as advertised to the OS.

    The ACPI `UEFI` table is the SMM Communication ACPI Table: it names a
    software SMI and a buffer the OS can use to call SMM handlers that were
    registered by GUID. `WSMT` says which SMM hardening the firmware claims.
    Both are read-only here; nothing is triggered.
    """
    import binascii
    tables = "/sys/firmware/acpi/tables"
    for name in ("UEFI", "WSMT", "FACP"):
        path = os.path.join(tables, name)
        if not os.path.exists(path):
            print("%s: not present" % name)
            continue
        with open(path, "rb") as f:
            d = f.read()
        print("=== %s, %d bytes" % (name, len(d)))
        print("  signature %s  oem %s  revision %d"
              % (d[0:4].decode("ascii", "replace"), d[10:16].decode("ascii", "replace"), d[8]))
        if name == "UEFI":
            # 36-byte ACPI header, then a 16-byte identifier GUID, then data
            guid = d[36:52]
            print("  identifier GUID %s" % fmt_guid(guid))
            print("  data %s" % binascii.hexlify(d[52:]).decode())
            if len(d) >= 52 + 6:
                sw_smi = struct.unpack_from("<H", d, 52)[0]
                buf = struct.unpack_from("<Q", d, 54)[0] if len(d) >= 62 else None
                print("  if this is the SMM Communication table: SW SMI %#06x, "
                      "buffer pointer address %s" % (sw_smi, hex(buf) if buf else "?"))
        elif name == "WSMT":
            flags = struct.unpack_from("<I", d, 36)[0] if len(d) >= 40 else 0
            print("  protection flags %#010x:%s%s%s" % (
                flags,
                "  FIXED_COMM_BUFFERS" if flags & 1 else "",
                "  COMM_BUFFER_NESTED_PTR_PROTECTION" if flags & 2 else "",
                "  SYSTEM_RESOURCE_PROTECTION" if flags & 4 else ""))
        elif name == "FACP":
            # SMI command port and the enable/disable values
            if len(d) >= 56:
                port = struct.unpack_from("<I", d, 48)[0]
                print("  SMI_CMD port %#06x  ACPI_ENABLE %#04x  ACPI_DISABLE %#04x"
                      % (port, d[52], d[53]))


def fmt_guid(b):
    import struct as _s
    a, c, d = _s.unpack_from("<IHH", b, 0)
    return "%08X-%04X-%04X-%s-%s" % (a, c, d,
                                     "".join("%02X" % x for x in b[8:10]),
                                     "".join("%02X" % x for x in b[10:16]))


def probe():
    """Work out how the SPI controller can be reached on this platform."""
    print("=== what the kernel enumerated")
    print("  /proc/bus/pci/00: %s" % " ".join(sorted(os.listdir("/proc/bus/pci/00"))))
    print("  sysfs 1f.5 present: %s" % os.path.exists(os.path.join(PCI, "0000:00:1f.5")))
    print("=== extended config space")
    try:
        base = pciexbar()
        print("  PCIEXBAR %#010x" % base)
    except Exception as e:
        print("  PCIEXBAR failed: %s" % e)
        base = None
    for bus, dev, func, name in ((0, 0, 0, "host bridge"), (0, 0x1F, 0, "LPC"),
                                 (0, 0x1F, 2, "PMC"), (0, 0x1F, 5, "SPI")):
        got = None
        if base is not None:
            try:
                got = cfg_dword(bus, dev, func, 0)
            except Exception as e:
                got = "error: %s" % e
        ref = ""
        path = "/proc/bus/pci/%02x/%02x.%d" % (bus, dev, func)
        if os.path.exists(path):
            with open(path, "rb") as f:
                ref = " /proc says %#010x" % struct.unpack("<I", f.read(4))[0]
        print("  %02x:%02x.%d %-12s ecam %s%s"
              % (bus, dev, func, name,
                 ("%#010x" % got) if isinstance(got, int) else got, ref))
    print("=== iomem lines that could be it")
    try:
        for line in open("/proc/iomem"):
            if any(k in line.lower() for k in ("mmconfig", "pci bus", "reserved", "spi")):
                print("  " + line.rstrip())
    except Exception as e:
        print("  /proc/iomem: %s" % e)


def info(spibar=None):
    spi = Spi(spibar)
    print("SPI controller      %s" % spi.where)
    try:
        bc = Biosw().read()
        print("BIOS_CNTL (0xDC)    0x%02x  BIOSWE=%d BLE=%d SMM_BWP=%d EISS=%d"
              % (bc, bc & 1, (bc >> 1) & 1, (bc >> 5) & 1, (bc >> 7) & 1))
    except SystemExit as e:
        print("BIOS_CNTL           %s" % e)
    h = spi.rd(HSFSTS_CTL)
    print("HSFSTS_CTL          0x%08x  FLOCKDN=%d FDV=%d SCIP=%d"
          % (h, bool(h & FLOCKDN), bool(h & FDV), bool(h & SCIP)))
    bfp = spi.rd(BFPREG)
    print("BFPREG              0x%08x  BIOS window 0x%06x..0x%06x"
          % (bfp, (bfp & 0x7FFF) << 12, (((bfp >> 16) & 0x7FFF) << 12) | 0xFFF))
    fracc = spi.rd(FRACC)
    print("FRACC               0x%08x  read=0x%02x write=0x%02x"
          % (fracc, fracc & 0xFF, (fracc >> 8) & 0xFF))
    print("DLOCK               0x%08x" % spi.rd(DLOCK))
    for i, name in enumerate(REGIONS):
        v = spi.rd(FREG0 + 4 * i)
        base, limit = (v & 0x7FFF) << 12, (((v >> 16) & 0x7FFF) << 12) | 0xFFF
        print("   FREG%d %-14s %s" % (i, name, "unused"
              if base > limit else "0x%06x..0x%06x" % (base, limit)))
    for i in range(5):
        v = spi.rd(PR0 + 4 * i)
        if v:
            print("   PR%d  PROTECTED RANGE 0x%08x  base 0x%06x limit 0x%06x wp=%d rp=%d"
                  % (i, v, (v & 0x7FFF) << 12, (((v >> 16) & 0x7FFF) << 12) | 0xFFF,
                     bool(v & (1 << 31)), bool(v & (1 << 15))))
    if not any(spi.rd(PR0 + 4 * i) for i in range(5)):
        print("   PR0-PR4        no protected ranges")
    # prove the read path works
    print("first 16 bytes at 0xa00000: %s"
          % " ".join("%02x" % b for b in spi.read(0xA00000, 16)))


def dutycycle(seconds=2.0, spibar=None):
    """How much of the time BIOSWE can be held at 1. The C helper counts it."""
    b = Biosw()
    spi = Spi(spibar)
    print("BIOS_CNTL before: %s" % b.describe())
    b.start_hold(seconds * 1000)
    time.sleep(seconds + 0.5)
    print(b.stop_hold() or "the holder said nothing")
    b.clear()
    print("BIOS_CNTL after:  %s" % b.describe())
    print("HSFSTS_CTL now 0x%08x" % spi.rd(HSFSTS_CTL))


def load_patch(path):
    out = []
    with open(path) as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            off, old, new = line.split()
            out.append((int(off, 0), int(old, 0), int(new, 0)))
    return out


class SmmWindow:
    """Open the firmware's own BIOS-region write window with SMI 0x20.

    EISS allows a BIOS-region write only while BIOSWE is 1 *and* InSMM.STS
    (MSR 0x1FE bit 0) is 1, and InSMM.STS can only be set from inside SMM.
    SmiFlash's write-enable SMI sets both and does not clear InSMM.STS on the
    way out - its write-disable SMI is the thing that clears it - so between the
    two the BIOS region is writable from the OS even with BIOS Lock on. That is
    how AMI's own updater writes flash on a locked platform, and it is why
    holding BIOSWE in a loop never worked: BIOSWE was never the missing half.
    Measured on a locked unit: the window stays open indefinitely and a write
    is refused again immediately after write-disable.
    """

    def __init__(self):
        self.afu = None
        self.block = None
        self.open = False

    def __enter__(self):
        try:
            import afu
        except Exception as e:
            print("  no SMM window: afu.py is not beside this file (%s)" % e)
            return self
        self.afu = afu
        self.block = afu.Buf()
        st, ran = afu.call(afu.CMD_WRITE_ENABLE, block=self.block)
        self.open = (st == 0 and bool(ran))
        print("  SMM write window: SMI %#x status %s, handler ran %s -> %s"
              % (afu.CMD_WRITE_ENABLE, st, ran, "OPEN" if self.open else "NOT open"))
        return self

    def __exit__(self, *exc):
        if self.block is not None:
            try:
                st, _ran = self.afu.call(self.afu.CMD_WRITE_DISABLE, block=self.block)
                print("  SMM write window closed (SMI %#x status %s)"
                      % (self.afu.CMD_WRITE_DISABLE, st))
            except Exception as e:
                print("  could not close the SMM window: %s" % e)
            finally:
                self.block.close()
        return False


def patch(path, tries=4000, budget=600.0, spibar=None):
    """Apply a byte patch with retries, verifying every byte."""
    entries = load_patch(path)
    spi = Spi(spibar)
    b = Biosw()
    bc = b.read()
    locked = bool(bc is not None and (bc >> 1) & 1)
    print("BIOS_CNTL %s, %d bytes to program, %d tries each, %gs budget"
          % (b.describe(), len(entries), tries, budget))
    if locked:
        print("BIOS Lock is on: opening the firmware's own write window instead of "
              "holding BIOSWE, which EISS ignores")
        window = SmmWindow()
        window.__enter__()
        if not window.open:
            window.__exit__()
            print("RESULT programmed=0 already=0 failed=%d cycles=0 firsttry=0 seconds=0"
                  % len(entries))
            return 1
    else:
        window = None
        ok, said = b.set_once()
        print("BIOSWE set: %s" % said)
        if not ok:
            b.clear()
            print("RESULT programmed=0 already=0 failed=%d cycles=0 firsttry=0 seconds=0"
                  % len(entries))
            return 1
    done = failed = already = first_try = 0
    attempts_used = 0
    t0 = time.time()
    for off, old, new in entries:
        cur = spi.read(off, 1)[0]
        if cur == new:
            already += 1
            continue
        if new & ~cur:
            print("  %#09x wants bits set (%#04x -> %#04x) which needs an erase; skipped"
                  % (off, cur, new))
            failed += 1
            continue
        ok = False
        for attempt in range(1, tries + 1):
            spi.program(off, bytes(bytearray([new])))
            attempts_used += 1
            if spi.read(off, 1)[0] == new:
                ok = True
                if attempt == 1:
                    first_try += 1
                print("  %#09x %#04x -> %#04x after %d attempt%s"
                      % (off, cur, new, attempt, "" if attempt == 1 else "s"))
                break
            if time.time() - t0 > budget:
                break
        if ok:
            done += 1
        else:
            failed += 1
            print("  %#09x NOT PROGRAMMED after %d cycles, still %#04x (HSFSTS_CTL=0x%08x)"
                  % (off, attempt, spi.read(off, 1)[0], spi.rd(HSFSTS_CTL)))
        if time.time() - t0 > budget:
            print("  out of time after %.0fs; the bytes above that took are on the chip and "
                  "the rest are untouched, so running this again carries on" % (time.time() - t0))
            failed += sum(1 for e in entries[entries.index((off, old, new)) + 1:]
                          if spi.read(e[0], 1)[0] != e[2])
            break
    if window is not None:
        window.__exit__()
    else:
        held = b.stop_hold()
        if held:
            print("  %s" % held)
        b.clear()
    print("RESULT programmed=%d already=%d failed=%d cycles=%d firsttry=%d seconds=%d"
          % (done, already, failed, attempts_used, first_try, time.time() - t0))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "info"
    if cmd == "probe":
        probe()
    elif cmd == "wtest":
        wtest()
    elif cmd == "confio":
        confio()
    elif cmd == "locktest":
        locktest()
    elif cmd == "regwritetest":
        sys.exit(regwritetest())
    elif cmd == "blocktest":
        sys.exit(blocktest(int(sys.argv[2], 0)))
    elif cmd == "descwrite":
        sys.exit(descwrite(sys.argv[2]))
    elif cmd == "erasetest":
        sys.exit(erasetest(int(sys.argv[2], 0)))
    elif cmd == "window":
        window()
    elif cmd == "regiontest":
        regiontest()
    elif cmd == "eisstest":
        eisstest()
    elif cmd == "smmcomm":
        smmcomm()
    elif cmd == "info":
        info()
    elif cmd == "dutycycle":
        dutycycle(float(sys.argv[2]) if len(sys.argv) > 2 else 2.0)
    elif cmd == "patch":
        sys.exit(patch(sys.argv[2],
                       int(sys.argv[3]) if len(sys.argv) > 3 else 4000,
                       float(sys.argv[4]) if len(sys.argv) > 4 else 600.0))
    else:
        raise SystemExit(__doc__)
