#!/usr/bin/env python3
"""The firmware's own flash service, over software SMI. Python 3.5.

SmiFlash registers software SMIs 0x20-0x25 on the SW dispatch protocol, which
is the channel AMI's own updater uses, and which nothing on this build vetoes:
the pre-dispatch callback chain in the module is empty and SecSMIFlash registers
neither a software SMI nor a GUID handler.

Its handler reads the caller's saved RBX and RCX to build a 64-bit pointer to a
parameter block:

    0x00  UINT64  data buffer, physical
    0x08  UINT32  address - the offset inside the BIOS region. The handler
                  computes `offset - 0x600000` in 32-bit arithmetic, which is
                  0xffa00000 + offset, the memory-mapped address of that byte.
    0x0c  UINT32  size
    0x10  UINT8   status, set to 1 if the operation failed

    0x20  flash write enable      0x23  program
    0x21  read                    0x24  flash write disable
    0x22  erase the 4 KB block    0x25  flash information, 0x3610-byte block

Why this reaches the chip when nothing else does: the work happens inside SMM,
where the firmware's flash driver sets BIOSWE and InSMM.STS itself
(PchSpiSmm.c), so BIOS Lock has no say. Nothing here touches the descriptor and
nothing needs a reboot.

  hub_afu.py info                      what the controller and the lock look like
  hub_afu.py read <offset> <n>         read through the firmware, a safe probe
  hub_afu.py program <patchfile>       program bytes, bit-clearing only
"""
import binascii
import mmap
import os
import struct
import subprocess
import sys

BIOSW = os.path.join(os.path.dirname(os.path.abspath(__file__)), "biosw")
PAGE = 4096
BIOS_BASE = 0xA00000          # where the BIOS region starts on the chip
CMD_WRITE_ENABLE = 0x20
CMD_READ = 0x21
CMD_ERASE = 0x22
CMD_PROGRAM = 0x23
CMD_WRITE_DISABLE = 0x24


LOW = 1 << 32


class Buf:
    """A pinned page and its physical address, kept below 4 GB.

    The handler assembles the block address from two separate reads of the
    saved registers - RBX for the low half, RCX for the high half - and it
    pre-zeroes both destinations and ignores whether either read succeeded. So
    if the high read comes back empty, the address collapses to its low 32
    bits: exactly right for a page under 4 GB, a wild pointer for one above it.
    Holding the buffers under 4 GB removes that whole question, and costs one
    scan of a pinned region.
    """

    @staticmethod
    def _scan(base, span, pages, want_low):
        """The first run of `pages` consecutive frames in a pinned region."""
        pfns = []
        with open("/proc/self/pagemap", "rb") as f:
            for i in range(span // PAGE):
                f.seek(((base + i * PAGE) // PAGE) * 8)
                entry = struct.unpack("<Q", f.read(8))[0]
                pfns.append(entry & ((1 << 55) - 1) if entry & (1 << 63) else 0)
        for i in range(len(pfns) - pages + 1):
            if not pfns[i]:
                continue
            if want_low and pfns[i] * PAGE >= LOW:
                continue
            if all(pfns[i + k] == pfns[i] + k for k in range(pages)):
                return base + i * PAGE, i * PAGE
        return None

    def __init__(self, low=True, span=64 * 1024 * 1024, pages=1):
        import ctypes
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        span = span if low else PAGE * pages
        self.m = mmap.mmap(-1, span)
        self.m.write(b"\0" * span)
        base = ctypes.addressof(ctypes.c_char.from_buffer(self.m))
        if libc.mlock(ctypes.c_void_p(base), ctypes.c_size_t(span)) != 0:
            raise SystemExit("mlock failed")
        self.virt, self.off, self.pages, self.low_ok = base, 0, pages, True
        if low:
            pfns = []
            with open("/proc/self/pagemap", "rb") as f:
                for i in range(span // PAGE):
                    f.seek(((base + i * PAGE) // PAGE) * 8)
                    entry = struct.unpack("<Q", f.read(8))[0]
                    pfns.append(entry & ((1 << 55) - 1) if entry & (1 << 63) else 0)
            found = None
            for i in range(len(pfns) - pages + 1):
                if not pfns[i] or pfns[i] * PAGE >= LOW:
                    continue
                # SmiFlash's flash-information command wants a 0x3610-byte
                # block, which is more than one page, and the firmware sees
                # physical memory - so those pages have to be consecutive
                # frames, not merely consecutive addresses in this process.
                if all(pfns[i + k] == pfns[i] + k for k in range(pages)):
                    found = (base + i * PAGE, i * PAGE)
                    break
            if found is None:
                # Only the modules that read a single 32-bit register need a low
                # page; the rest take a full 64-bit address, so a high page is
                # still worth having rather than giving up.
                for i in range(len(pfns) - pages + 1):
                    if pfns[i] and all(pfns[i + k] == pfns[i] + k
                                       for k in range(pages)):
                        found = (base + i * PAGE, i * PAGE)
                        break
                if found is None:
                    raise SystemExit("no run of %d consecutive frames in %d MB"
                                     % (pages, span // (1024 * 1024)))
                self.low_ok = False
            else:
                self.low_ok = True
            self.virt, self.off = found
        self.phys = self._phys(self.virt)

    @staticmethod
    def _phys(virt):
        with open("/proc/self/pagemap", "rb") as f:
            f.seek((virt // PAGE) * 8)
            entry = struct.unpack("<Q", f.read(8))[0]
        if not entry & (1 << 63):
            raise SystemExit("the page is not present, so it has no frame number")
        pfn = entry & ((1 << 55) - 1)
        if pfn == 0:
            raise SystemExit("/proc/self/pagemap gave frame 0: this kernel hides it")
        return pfn * PAGE + (virt % PAGE)

    def refresh(self):
        """Look the physical address up again.

        mlock keeps the page in memory but does not pin it to one frame - the
        kernel is still free to migrate it - so a frame number cached when the
        buffer was made can be stale by the time an SMI uses it, and then the
        firmware reads and writes someone else's page. Cheap to redo, so it is
        redone before every call.
        """
        self.phys = self._phys(self.virt)
        return self.phys

    def verify(self):
        """Prove the physical address really is this page.

        Everything here depends on /proc/self/pagemap telling the truth about
        where the page lives, and if it does not, the firmware reads and writes
        somebody else's memory while this page keeps its filler - which looks
        exactly like a handler that did not run. So: put a pattern in the page
        and look for it at that physical address through /dev/mem.
        """
        import os as _os
        magic = _os.urandom(16)
        self.write(magic)
        page = self.phys & ~(PAGE - 1)
        off = self.phys - page
        try:
            f = _os.open("/dev/mem", _os.O_RDONLY)
        except OSError as e:
            return None, "cannot open /dev/mem: %s" % e
        try:
            m = mmap.mmap(f, PAGE, mmap.MAP_SHARED, mmap.PROT_READ, offset=page)
        except Exception as e:
            _os.close(f)
            return None, "cannot map %#x: %s" % (page, e)
        try:
            seen = m[off:off + 16]
        finally:
            m.close()
            _os.close(f)
        return seen == magic, binascii.hexlify(seen).decode()

    def write(self, data, off=0):
        self.m.seek(self.off + off)
        self.m.write(data)

    def read(self, n, off=0):
        self.m.seek(self.off + off)
        return self.m.read(n)

    def close(self):
        self.m.close()


FORM = os.environ.get("DVH_SMI_FORM", "smi")


def raise_smi(cmd, phys, form=None):
    pr = subprocess.Popen([BIOSW, form or FORM, hex(cmd), hex(phys)],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out, err = pr.communicate()
    if pr.returncode != 0:
        raise SystemExit("biosw smi failed: %s"
                         % (out + err).decode("utf-8", "replace").strip())
    return (out + err).decode("utf-8", "replace").strip()


SENTINEL = 0xEE


def call(cmd, offset=0, size=0, data_phys=0, block=None):
    """One SmiFlash command.

    Returns (status, ran). The handler zeroes the status byte as soon as it is
    past its SMRAM check, so a sentinel left there beforehand is what
    distinguishes a command that was carried out from one that never reached
    the handler at all - without it, a status of 0 is just the 0 we wrote.
    """
    block.refresh()
    block.write(struct.pack("<QIIQ", data_phys, offset & 0xFFFFFFFF,
                            size & 0xFFFFFFFF, SENTINEL))
    raise_smi(cmd, block.phys)
    status = block.read(1, 0x10)[0]
    return status, status != SENTINEL


def afu_read(offset, n, block=None, data=None):
    """Read through the firmware's own flash service. Changes nothing."""
    own_block = block is None
    b = block or Buf()
    d = data or Buf()
    try:
        n = min(n, PAGE)
        d.refresh()
        d.write(b"\xa5" * n)              # so an untouched buffer is obvious
        status, ran = call(CMD_READ, offset, n, d.phys, block=b)
        got = d.read(n)
        return (status if ran else None), got
    finally:
        if own_block:
            b.close()
            d.close()


MSR_SMI_COUNT = 0x34


def smi_count(cpu=0):
    try:
        with open("/dev/cpu/%d/msr" % cpu, "rb") as f:
            f.seek(MSR_SMI_COUNT)
            return struct.unpack("<Q", f.read(8))[0]
    except Exception:
        return None


def bios_cntl():
    return subprocess.check_output([BIOSW, "get"]).decode().strip()


def probe():
    """Find out whether SmiFlash's handler runs at all, and how far it gets.

    Three things are observable without touching a single byte of flash:

      - the handler zeroes the status byte at block+0x10 once it is past its
        SMRAM check, so a sentinel left there says whether it ran
      - MSR_SMI_COUNT says whether an SMI was taken at all
      - command 0x20 ends in the flash driver's DeviceWriteEnable, and BIOSWE
        stays set after SMM returns, so BIOS_CNTL changing from 0xaa to 0xab is
        proof the whole path worked - including that BIOS Lock did not stop it

    Command 0x24 puts BIOSWE back afterwards either way.
    """
    b, d = Buf(), Buf()
    try:
        print("BIOS_CNTL before      %s" % bios_cntl())
        print("block at %#x, data buffer at %#x" % (b.phys, d.phys))
        for cmd, name in ((0x20, "flash write enable"), (0x21, "read"),
                          (0x22, "erase (address left at 0, nothing erased yet)"),
                          (0x23, "program"), (0x24, "flash write disable")):
            if cmd in (0x22, 0x23):
                print("  SMI %#04x %-44s skipped: it would write" % (cmd, name))
                continue
            # a sentinel the handler is known to overwrite with 0
            b.write(struct.pack("<QIIQ", d.phys, 0, 64, 0))
            b.write(b"\xee", 0x10)
            before = b.read(0x18)
            n0 = smi_count()
            said = raise_smi(cmd, b.phys)
            n1 = smi_count()
            after = b.read(0x18)
            print("  SMI %#04x %-30s SMI_COUNT %s -> %s" % (cmd, name, n0, n1))
            print("        block %s" % binascii.hexlify(before).decode())
            print("           -> %s%s" % (binascii.hexlify(after).decode(),
                                          "" if after != before else "   UNCHANGED"))
            print("        status byte %#04x -> %#04x%s"
                  % (before[0x10], after[0x10],
                     "   the handler ran and cleared the sentinel"
                     if after[0x10] != 0xEE else "   sentinel still there"))
            print("        BIOS_CNTL now %s" % bios_cntl())
    finally:
        b.write(struct.pack("<QIIQ", 0, 0, 0, 0))
        raise_smi(0x24, b.phys)
        print("BIOS_CNTL after putting write-disable back  %s" % bios_cntl())
        b.close()
        d.close()
    return 0


def pin(cpu):
    """Pin this process, and so the helper it spawns, to one CPU.

    The handler takes the address of its parameter block out of the saved RBX
    and RCX of whichever CPU the dispatcher names in SwSmiCpuIndex. If that
    ever resolves to a different core than the one that executed the OUT, the
    handler reads another core's registers, follows a wild pointer, and this
    page keeps its filler - which is indistinguishable from a handler that
    never ran. Pinning removes the question.
    """
    try:
        os.sched_setaffinity(0, {cpu})
        return True
    except Exception as e:
        print("  cannot pin to cpu %d: %s" % (cpu, e))
        return False


def cputest(offset=0, size=16):
    """Try the same read pinned to each CPU in turn."""
    want = None
    ncpu = len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else 4
    print("BIOS_CNTL %s, %d cpus" % (bios_cntl(), ncpu))
    for cpu in range(ncpu):
        if not pin(cpu):
            continue
        b, d = Buf(), Buf()
        try:
            status, got = afu_read(offset, size, block=b, data=d)
            print("  cpu %d  block %#011x  %s  %s"
                  % (cpu, b.phys,
                     "status %#04x" % status if status is not None
                     else "HANDLER DID NOT RUN",
                     binascii.hexlify(got).decode()))
        finally:
            b.close()
            d.close()
    return 0


CMD_INFO = 0x25
INFO_SIZE = 0x3610


def low_buf(pages=1, cap=2048 * 1024 * 1024, chunk=256 * 1024 * 1024):
    """A buffer under 4 GB, by filling the high zone until the low one is used.

    Linux hands out pages from the highest zone first, so on a 6 GB machine
    everything lands above 4 GB until that zone is exhausted. The modules that
    take their block address from a single 32-bit register need a low page, so
    the only way to get one from user space is to hold enough high memory that
    the allocator has to come down. Each chunk stays pinned until a low page
    turns up, then the rest are released.
    """
    import ctypes
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    try:
        # this Python build has no resource module, so raise the lock limit the
        # long way round; failing is fine, mlock just does less
        import resource
        resource.setrlimit(resource.RLIMIT_MEMLOCK,
                           (resource.RLIM_INFINITY, resource.RLIM_INFINITY))
    except Exception:
        pass
    held, taken = [], 0
    while taken < cap:
        try:
            m = mmap.mmap(-1, chunk)
            m.write(b"\0" * chunk)
        except Exception as e:
            print("  stopped filling at %d MB: %s" % (taken // (1 << 20), e))
            break
        base = ctypes.addressof(ctypes.c_char.from_buffer(m))
        libc.mlock(ctypes.c_void_p(base), ctypes.c_size_t(chunk))
        held.append((m, base))
        taken += chunk
        hit = Buf._scan(base, chunk, pages, True)
        if hit:
            b = Buf.__new__(Buf)
            b.m, b.virt, b.off, b.pages, b.low_ok = m, hit[0], hit[1], pages, True
            b.phys = Buf._phys(b.virt)
            print("  found a low page at %#x after pinning %d MB"
                  % (b.phys, taken // (1 << 20)))
            for mm, _ in held[:-1]:
                mm.close()
            return b
    for mm, _ in held:
        mm.close()
    return None


def flashinfo(block=None):
    """SMI 0x25, the flash-information command - what AFU calls first.

    The program handler converts its address by subtracting a global, where the
    read handler uses the constant 0x600000. A program with that global still
    zero gets a nonsense address and comes back with status 1, which is exactly
    what was measured, so this is the step that is missing. It needs a
    0x3610-byte block in physically consecutive frames.
    """
    own = block is None
    b = block or Buf(pages=4)
    try:
        if b.pages * PAGE < INFO_SIZE:
            raise SystemExit("the block is %d bytes, this command needs %d"
                             % (b.pages * PAGE, INFO_SIZE))
        b.refresh()
        b.write(b"\0" * INFO_SIZE)
        b.write(struct.pack("<B", 2), 4)        # the handler checks byte 4 == 2
        b.write(b"\xee", 0x10)
        before = b.read(0x20)
        raise_smi(CMD_INFO, b.phys)
        after = b.read(0x20)
        print("  SMI %#04x flash information, block at %#x (%d frames)"
              % (CMD_INFO, b.phys, b.pages))
        print("      before %s" % binascii.hexlify(before).decode())
        print("      after  %s%s" % (binascii.hexlify(after).decode(),
                                     "   UNCHANGED" if after == before else ""))
        return after != before
    finally:
        if own:
            b.close()


def probe3(force_low=True):
    """Is any of the other three flash-capable SMI modules reachable?

    Each one leaves a mark of its own once it is past its signature and SMRAM
    checks, so reachability can be settled without writing a thing:

      Ofbd, SMI 0x26          checks 'OFBD' at +0 and a size at +6, then sets
                              +4 to 0x210 and bit 0 of +0x0c
      MicrocodeUpdate, 0x44   checks the word 0xd042 at +0, then clears it
      SmbiosDmiEdit, 0x50-53  block from RBX alone; watched for any change

    AFU's own guide confirms SMI 0x26 is OFBD, so that number is not a guess.
    """
    b = (low_buf() if force_low else None) or Buf()
    try:
        print("BIOS_CNTL %s, block at %#x%s"
              % (bios_cntl(), b.phys,
                 "" if b.low_ok else "  (ABOVE 4 GB - the two modules that read a "
                 "single 32-bit register cannot be trusted at this address)"))

        b.refresh()
        b.write(b"\0" * 0x80)
        b.write(b"OFBD" + struct.pack("<HH", 0xEEEE, 0x40), 0)
        before = b.read(0x20)
        raise_smi(0x26, b.phys, form="smiall")
        after = b.read(0x20)
        ver = struct.unpack_from("<H", after, 4)[0]
        print("  Ofbd            SMI 0x26  +4 %#06x -> %#06x, +0x0c %#06x  %s"
              % (struct.unpack_from("<H", before, 4)[0], ver,
                 struct.unpack_from("<H", after, 0x0C)[0],
                 "REACHED (it stamped its version)" if ver == 0x210
                 else "no answer"))
        print("                  block %s" % binascii.hexlify(after).decode())

        b.refresh()
        b.write(b"\0" * 0x80)
        b.write(struct.pack("<H", 0xD042), 0)
        b.write(struct.pack("<I", 0xFFFFFFFF), 0x18)
        before = b.read(0x20)
        raise_smi(0x44, b.phys, form="smiall")
        after = b.read(0x20)
        sig = struct.unpack_from("<H", after, 0)[0]
        print("  MicrocodeUpdate SMI 0x44  +0 %#06x -> %#06x, +0x18 %#010x  %s"
              % (0xD042, sig, struct.unpack_from("<I", after, 0x18)[0],
                 "REACHED (it cleared the signature)" if sig != 0xD042
                 else "no answer"))
        print("                  block %s" % binascii.hexlify(after).decode())

        for cmd in (0x50, 0x51, 0x52, 0x53):
            b.refresh()
            b.write(b"\xee" * 0x80)
            before = b.read(0x40)
            raise_smi(cmd, b.phys, form="smiall")
            after = b.read(0x40)
            print("  SmbiosDmiEdit   SMI %#04x %s" % (
                cmd, "block UNCHANGED" if after == before else "BLOCK CHANGED"))
            if after != before:
                print("                  %s" % binascii.hexlify(after).decode())
    finally:
        b.close()
    return 0


def smionly(cmd, off=0, size=0, value=0x5A):
    """Fire exactly one SMI and nothing else.

    Needed because a bus capture triggers on a single CS# edge: if write enable
    and program are both fired, a trigger cannot be attributed to either one.
    """
    b, d = Buf(), Buf()
    try:
        print("BIOS_CNTL before %s" % bios_cntl())
        if size:
            d.refresh()
            d.write(bytes(bytearray([value] * size)))
            st, ran = call(cmd, off, size, d.phys, block=b)
        elif off:
            # erase takes an offset and no buffer; without this an erase could
            # only be fired through tryerase, which ends in a write disable and
            # so cannot be told apart on a single-edge bus capture
            st, ran = call(cmd, off, 0, 0, block=b)
        else:
            st, ran = call(cmd, block=b)
        print("  SMI %#x ALONE: status %#04x, handler ran %s" % (cmd, st, ran))
        print("BIOS_CNTL after  %s" % bios_cntl())
    finally:
        b.close()
        d.close()
    return 0


def pokes(specs, value=0x5A):
    """Program runs of bytes at several offset:size pairs, then stop.

    The point is to find what the flash driver's program call will accept: a
    single byte came back with status 1, so size and alignment are what is left
    to test. Every target has to be erased space, where turning 0xff into
    anything is a plain bit-clear and harms nothing, and the chip is read with
    flashrom afterwards because the firmware's own read has been measured not
    to mirror it.
    """
    b, d = Buf(), Buf()
    try:
        print("BIOS_CNTL %s" % bios_cntl())
        st, ran = call(CMD_WRITE_ENABLE, block=b)
        print("  write enable: status %#04x, ran %s" % (st, ran))
        for spec in specs:
            off, _, size = spec.partition(":")
            off, size = int(off, 0), int(size, 0) if size else 1
            d.refresh()
            d.write(bytes(bytearray([value] * size)))
            st, ran = call(CMD_PROGRAM, off, size, d.phys, block=b)
            print("  program offset %#09x (chip %#09x) size %-4d  status %#04x  ran %s%s"
                  % (off, BIOS_BASE + off, size, st, ran,
                     "   <- reported OK" if st == 0 and ran else ""))
    finally:
        st, ran = call(CMD_WRITE_DISABLE, block=b)
        print("  write disable: status %#04x, ran %s" % (st, ran))
        print("  BIOS_CNTL %s" % bios_cntl())
        b.close()
        d.close()
    return 0


def tryerase(offset):
    """SMI 0x22 on a block that is already erased - a no-op, whatever happens.

    If erase reports success where program reports failure, the flash driver is
    reachable and working and only the program path is being refused; if both
    fail, nothing of the driver is usable from here. Only ever point this at a
    block known to be 0xff throughout.
    """
    b, _d = Buf(), None
    try:
        print("BIOS_CNTL %s" % bios_cntl())
        st, ran = call(CMD_WRITE_ENABLE, block=b)
        print("  write enable: status %#04x, ran %s, BIOS_CNTL %s"
              % (st, ran, bios_cntl()))
        st, ran = call(CMD_ERASE, offset, 0, 0, block=b)
        print("  erase offset %#09x (chip %#09x, 4 KB block): status %#04x, ran %s%s"
              % (offset, BIOS_BASE + offset, st, ran,
                 "   <- the driver works" if st == 0 and ran else ""))
    finally:
        st, ran = call(CMD_WRITE_DISABLE, block=b)
        print("  write disable: status %#04x, ran %s, BIOS_CNTL %s"
              % (st, ran, bios_cntl()))
        b.close()
    return 0


def poke(offset, value):
    """Program one byte, and do not pretend to verify it here.

    SMI 0x21 has been measured returning NVRAM content that matches neither
    store byte for byte, so it is not a trustworthy mirror of the chip and must
    not be used to check a write. The only honest check is an independent
    flashrom read afterwards, which is also what says where the write actually
    landed - so this prints the status bytes and stops.
    """
    b, d = Buf(), Buf()
    try:
        print("BIOS_CNTL %s" % bios_cntl())
        big = Buf(pages=4)
        try:
            flashinfo(block=big)
        finally:
            big.close()
        st, ran = call(CMD_WRITE_ENABLE, block=b)
        print("  SMI %#04x write enable: status %#04x, handler ran %s"
              % (CMD_WRITE_ENABLE, st, ran))
        d.refresh()
        d.write(bytes(bytearray([value])))
        st, ran = call(CMD_PROGRAM, offset, 1, d.phys, block=b)
        print("  SMI %#04x program offset %#09x (chip %#09x) = %#04x: "
              "status %#04x, handler ran %s"
              % (CMD_PROGRAM, offset, BIOS_BASE + offset, value, st, ran))
        print("  BIOS_CNTL now %s" % bios_cntl())
    finally:
        st, ran = call(CMD_WRITE_DISABLE, block=b)
        print("  SMI %#04x write disable: status %#04x, handler ran %s"
              % (CMD_WRITE_DISABLE, st, ran))
        b.close()
        d.close()
    print("now read the chip with flashrom and diff: that is the only honest check")
    return 0


def reads(specs):
    """Read several offset:size pairs and print them, to check addressing.

    The firmware's read is the only way to see what it thinks is at an address,
    so comparing a few of these against a known dump is how the address
    convention gets pinned down - in particular whether an odd offset or an
    odd length is handled at all.
    """
    b, d = Buf(), Buf()
    try:
        print("BIOS_CNTL %s" % bios_cntl())
        for spec in specs:
            off, _, size = spec.partition(":")
            off = int(off, 0)
            size = int(size, 0) if size else 16
            status, got = afu_read(off, size, block=b, data=d)
            print("  offset %#09x (chip %#09x) size %-4d %s  %s"
                  % (off, BIOS_BASE + off, size,
                     "status %#04x" % status if status is not None
                     else "HANDLER DID NOT RUN",
                     binascii.hexlify(got).decode()))
    finally:
        b.close()
        d.close()
    return 0


def info():
    out = subprocess.check_output([BIOSW, "get"]).decode().strip()
    print("BIOS_CNTL %s" % out)
    b, d = Buf(), Buf()
    print("block at %#x, data buffer at %#x" % (b.phys, d.phys))
    for name, buf in (("block", b), ("data buffer", d)):
        ok, what = buf.verify()
        print("  %-12s at %#x: pagemap is %s  (/dev/mem shows %s)"
              % (name, buf.phys,
                 "right" if ok else ("WRONG" if ok is False else "unknown"), what))
    print("the BIOS region starts at %#x on the chip, so offset k is byte %#x + k"
          % (BIOS_BASE, BIOS_BASE))
    b.close()
    d.close()


def readtest(offset, n):
    """Read the same bytes two ways and say whether the firmware agrees."""
    b, d = Buf(), Buf()
    try:
        print("BIOS_CNTL %s" % subprocess.check_output([BIOSW, "get"]).decode().strip())
        status, got = afu_read(offset, n, block=b, data=d)
        print("  SMI %#x read offset %#x (%s on the chip), %d bytes, %s"
              % (CMD_READ, offset, hex(BIOS_BASE + offset), n,
                 "status %#04x" % status if status is not None
                 else "HANDLER DID NOT RUN"))
        print("  back: %s" % binascii.hexlify(got).decode())
        if got == b"\xa5" * n:
            print("  the buffer is untouched, so nothing answered")
            return 1
        print("  the firmware filled the buffer, so the channel works")
        return 0
    finally:
        b.close()
        d.close()


def program(path, tries=4):
    """Program a bit-clearing byte patch through the firmware, in SMM.

    The patch file is the same `offset old new` form the SPI writer takes, with
    offsets in whole-chip terms. Every change has to clear bits only, so no
    erase is needed and a write that does not take can simply be repeated.
    """
    want = []
    with open(path) as f:
        for line in f:
            line = line.split("#")[0].strip()
            if not line:
                continue
            off, old, new = [int(x, 0) for x in line.split()]
            if off < BIOS_BASE:
                raise SystemExit("offset %#x is below the BIOS region" % off)
            if new & ~old:
                raise SystemExit("%#x: %#04x -> %#04x sets bits; refusing" % (off, old, new))
            want.append((off, old, new))
    print("BIOS_CNTL %s" % subprocess.check_output([BIOSW, "get"]).decode().strip())
    print("%d bytes to program through the firmware's own flash service" % len(want))
    b, d = Buf(), Buf()
    programmed = already = failed = 0
    try:
        st, ran = call(CMD_WRITE_ENABLE, block=b)
        print("  SMI %#x flash write enable, status %#x, handler ran %s"
              % (CMD_WRITE_ENABLE, st, ran))
        for off, old, new in want:
            k = off - BIOS_BASE
            status, cur = afu_read(k, 1, block=b, data=d)
            if cur[0] == new:
                print("  %#09x already %#04x" % (off, new))
                already += 1
                continue
            for attempt in range(1, tries + 1):
                d.write(bytes(bytearray([new])))
                d.refresh()
                st, ran = call(CMD_PROGRAM, k, 1, d.phys, block=b)
                status, cur = afu_read(k, 1, block=b, data=d)
                if cur[0] == new:
                    print("  %#09x %#04x -> %#04x after %d attempt(s), status %#x"
                          % (off, old, new, attempt, st))
                    programmed += 1
                    break
            else:
                print("  %#09x NOT PROGRAMMED, still %#04x" % (off, cur[0]))
                failed += 1
    finally:
        st, ran = call(CMD_WRITE_DISABLE, block=b)
        print("  SMI %#x flash write disable, status %#x, handler ran %s"
              % (CMD_WRITE_DISABLE, st, ran))
        b.close()
        d.close()
    print("RESULT programmed=%d already=%d failed=%d" % (programmed, already, failed))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "info"
    if cmd == "probe3":
        sys.exit(probe3())
    elif cmd == "tryerase":
        sys.exit(tryerase(int(sys.argv[2],0)))
    elif cmd == "smionly":
        sys.exit(smionly(int(sys.argv[2], 0),
                         int(sys.argv[3], 0) if len(sys.argv) > 3 else 0,
                         int(sys.argv[4], 0) if len(sys.argv) > 4 else 0))
    elif cmd == "pokes":
        sys.exit(pokes(sys.argv[2:]))
    elif cmd == "flashinfo":
        sys.exit(0 if flashinfo() else 1)
    elif cmd == "poke":
        sys.exit(poke(int(sys.argv[2],0), int(sys.argv[3],0)))
    elif cmd == "cputest":
        sys.exit(cputest(int(sys.argv[2],0) if len(sys.argv)>2 else 0,
                         int(sys.argv[3],0) if len(sys.argv)>3 else 16))
    elif cmd == "reads":
        sys.exit(reads(sys.argv[2:]))
    elif cmd == "probe":
        sys.exit(probe())
    elif cmd == "info":
        info()
    elif cmd == "read":
        sys.exit(readtest(int(sys.argv[2], 0),
                          int(sys.argv[3], 0) if len(sys.argv) > 3 else 64))
    elif cmd == "program":
        sys.exit(program(sys.argv[2]))
    else:
        raise SystemExit(__doc__)
