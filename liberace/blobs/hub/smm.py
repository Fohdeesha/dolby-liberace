#!/usr/bin/env python3
"""The firmware's own OS-to-SMM channel on the hub. Python 3.5.

The ACPI `UEFI` table on this unit is the **SMM Communication ACPI Table**
(identifier GUID C68ED8E2-9DC6-4CBD-9D94-DB65ACC5C332). It tells the OS two
things: a software SMI number, and the address of a pointer to a communication
buffer. An OS writes

    EFI_SMM_COMMUNICATE_HEADER { EFI_GUID HandlerType; UINT64 MessageLength;
                                 UINT8 Data[MessageLength] }

into that buffer and raises the SMI; SMM looks the GUID up among the handlers
registered with SmiHandlerRegister and calls the one that matches. A GUID
nobody registered just comes back as an error, which makes probing safe.

Why this matters here: with BIOS Lock on, nothing in the OS can write the flash
- but **SMM can**, and the firmware's own handlers run there. If a handler that
writes variables or flash is reachable this way, the firmware does the write for
us. This unit's WSMT advertises protection flags 0, i.e. none of
FIXED_COMM_BUFFERS, COMM_BUFFER_NESTED_PTR_PROTECTION or
SYSTEM_RESOURCE_PROTECTION.

  hub_smm.py info                     parse the table, show the buffer (read-only)
  hub_smm.py probe                    call a GUID nobody registered, to see the shape
  hub_smm.py call <guid> <hex>        one request, then dump what came back
  hub_smm.py getvar <name> <guid>     SMM variable GetVariable, a read
"""
import binascii
import mmap
import os
import struct
import subprocess
import sys

ACPI = "/sys/firmware/acpi/tables"
SMM_COMM_GUID = "C68ED8E2-9DC6-4CBD-9D94-DB65ACC5C332"
BIOSW = os.path.join(os.path.dirname(os.path.abspath(__file__)), "biosw")

# handler GUIDs worth asking for, most useful first
KNOWN = [
    ("EDK2 SMM Variable", "ED32D533-99E6-4209-9CC0-2D72CDD998A7"),
    ("EDK2 SMM Variable write", "93BA1826-DFFB-45DD-82A7-E7DCAA3BBDF3"),
    ("EDK2 Fault Tolerant Write", "3868FC3B-7E45-43A7-906C-4BA47DE1754D"),
    ("EDK2 SMM LockBox", "2A3CFEBD-27E8-4D0A-8B79-D688C2A3E1C0"),
    ("AMI Flash", "BC327DBD-B982-4F55-9F79-056AD7E987C5"),
    ("AMI Ofbd", "57E56594-CE95-46AD-9531-3C49310CA7CE"),
    ("AMI SecSMIFlash", "3370A4BD-8C23-4565-A2A2-065FEEDE6080"),
    ("AMI NvramSmm", "CEF5B9A3-476D-497F-9FDC-E98143E0422C"),
]


def guid_bytes(text):
    """'ED32D533-99E6-4209-9CC0-2D72CDD998A7' -> the 16 bytes EFI uses."""
    p = text.strip().replace("{", "").replace("}", "").split("-")
    a = int(p[0], 16)
    b = int(p[1], 16)
    c = int(p[2], 16)
    rest = binascii.unhexlify(p[3] + p[4])
    return struct.pack("<IHH", a, b, c) + rest


def guid_text(b):
    a, c, d = struct.unpack_from("<IHH", b, 0)
    return "%08X-%04X-%04X-%s-%s" % (a, c, d,
                                     binascii.hexlify(b[8:10]).decode().upper(),
                                     binascii.hexlify(b[10:16]).decode().upper())


def mmio(phys, size=0x1000):
    f = open("/dev/mem", "r+b")
    page = phys & ~0xFFF
    m = mmap.mmap(f.fileno(), size + (phys - page), mmap.MAP_SHARED,
                  mmap.PROT_READ | mmap.PROT_WRITE, offset=page)
    return f, m, phys - page


def table():
    """(sw_smi, buffer_pointer_address, raw) from the SMM Communication table."""
    path = os.path.join(ACPI, "UEFI")
    with open(path, "rb") as f:
        return parse_table(f.read())


def parse_table(d):
    ident = d[36:52]
    if guid_text(ident).upper() != SMM_COMM_GUID:
        raise SystemExit("the ACPI UEFI table is not the SMM Communication table "
                         "(identifier %s)" % guid_text(ident))
    # A UEFI ACPI data table is a 36-byte ACPI header, a 16-byte identifier and
    # a UINT16 DataOffset; the table's own contents start at DataOffset. For the
    # SMM Communication table those contents are UINT32 SwSmiNumber then
    # UINT64 BufferPtrAddress.
    data_off = struct.unpack_from("<H", d, 52)[0]
    if not 54 <= data_off <= len(d) - 12:
        raise SystemExit("DataOffset %d makes no sense in a %d-byte table"
                         % (data_off, len(d)))
    sw = struct.unpack_from("<I", d, data_off)[0]
    ptr = struct.unpack_from("<Q", d, data_off + 4)[0]
    return sw, ptr, d


def iomem():
    """[(start, end, label)] from /proc/iomem, so no bogus address is ever mapped.

    Mapping /dev/mem at an address with no memory behind it kills the process
    with SIGBUS, and the table's fields are not quite where EDK2's header says,
    so every candidate is checked against this first.
    """
    out = []
    with open("/proc/iomem") as f:
        for line in f:
            rng, _, label = line.strip().partition(" : ")
            a, _, b = rng.partition("-")
            try:
                out.append((int(a, 16), int(b, 16), label))
            except ValueError:
                pass
    return out


def where(addr, ranges=None):
    for a, b, label in (ranges or iomem()):
        if a <= addr <= b:
            return label
    return None


def buffer_address():
    """(sw smi value, pointer address, what the pointer holds, labels)."""
    sw, ptr, d = table()
    ranges = iomem()
    label = where(ptr, ranges)
    if label is None:
        raise SystemExit("the table's buffer pointer %#x is not in any range "
                         "/proc/iomem knows, so mapping it would fault" % ptr)
    f, m, o = mmio(ptr, 0x1000)
    try:
        addr = struct.unpack_from("<Q", m, o)[0]
    finally:
        m.close()
        f.close()
    return sw & 0xFF, ptr, addr, label, where(addr, ranges)


def info():
    sw, ptr, d = table()
    print("SMM Communication ACPI table, %d bytes" % len(d))
    print("  raw: %s" % binascii.hexlify(d).decode())
    print("  DataOffset %d, SwSmiNumber %#x, BufferPtrAddress %#x"
          % (struct.unpack_from("<H", d, 52)[0], sw, ptr))
    sw8, ptr, addr, plabel, blabel = buffer_address()
    print("  pointer %#x (%s) holds %#x (%s)" % (ptr, plabel, addr, blabel))
    with open(os.path.join(ACPI, "FACP"), "rb") as f:
        facp = f.read()
    print("  SMI command port from FACP: %#06x" % struct.unpack_from("<I", facp, 48)[0])


PAGE = 4096


class OwnBuffer:
    """A page of our own memory, and its physical address.

    The ACPI table gives the address of a *pointer*: the OS puts the physical
    address of its own communication buffer there and then raises the SMI. The
    pointer reads 0 until something does that. Getting a physical address from
    user space means pinning a page and asking /proc/self/pagemap for its frame
    number, which the kernel here allows because we are root.
    """

    def __init__(self):
        self.m = mmap.mmap(-1, PAGE)
        self.m.write(b"\0" * PAGE)
        self.m.seek(0)
        try:
            import ctypes
            libc = ctypes.CDLL("libc.so.6", use_errno=True)
            addr = ctypes.addressof(ctypes.c_char.from_buffer(self.m))
            if libc.mlock(ctypes.c_void_p(addr), ctypes.c_size_t(PAGE)) != 0:
                raise OSError("mlock failed")
            self.virt = addr
        except Exception as e:
            raise SystemExit("could not pin a page: %s" % e)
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

    def write(self, data):
        self.m.seek(0)
        self.m.write(data + b"\0" * (PAGE - len(data)))

    def read(self, n=PAGE):
        self.m.seek(0)
        return self.m.read(n)

    def close(self):
        self.m.close()


MSR_SMI_COUNT = 0x34


def smi_count(cpu=0):
    """MSR_SMI_COUNT: how many SMIs this core has taken. Proof an SMI landed."""
    try:
        with open("/dev/cpu/%d/msr" % cpu, "rb") as f:
            f.seek(MSR_SMI_COUNT)
            return struct.unpack("<Q", f.read(8))[0]
    except Exception:
        return None


def raise_smi(value, data=0x00, port=0xB2, via="outb"):
    """The conventional AMI sequence: data byte to 0xB3, then the value to 0xB2.

    `via="smi"` goes through the helper's inline-assembly path instead, the one
    that also sets RBX and RCX. It makes no difference to this channel, which
    takes its buffer from the pointer the ACPI table names - and that is the
    point: it is a safe way to find out whether that path raises an SMI at all,
    because here the registers are ignored.
    """
    if via == "smi":
        pr = subprocess.Popen([BIOSW, "smi", hex(value), "0"],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, err = pr.communicate()
        if pr.returncode != 0:
            return pr.returncode, (out + err).decode("utf-8", "replace").strip()
        return 0, "ok"
    for p, v in ((port + 1, data), (port, value)):
        pr = subprocess.Popen([BIOSW, "outb", hex(p), hex(v)],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, err = pr.communicate()
        if pr.returncode != 0:
            return pr.returncode, (out + err).decode("utf-8", "replace").strip()
    return 0, "ok"


def communicate(guid, data=b"", reply=0x100, sw=None, verbose=True, buf=None,
                via="outb"):
    """One SMM communicate request. Returns (sent, got back)."""
    sw8, ptr, _addr = buffer_address()[:3]
    sw8 = sw if sw is not None else sw8
    own = buf or OwnBuffer()
    header = guid_bytes(guid) + struct.pack("<Q", len(data))
    own.write(header + data)
    before = own.read(reply)
    f, m, o = mmio(ptr, 0x1000)
    try:
        was = struct.unpack_from("<Q", m, o)[0]
        struct.pack_into("<Q", m, o, own.phys)
        n0 = smi_count()
        rc, said = raise_smi(sw8, via=via)
        n1 = smi_count()
        struct.pack_into("<Q", m, o, was)   # leave the pointer as we found it
    finally:
        m.close()
        f.close()
    after = own.read(reply)
    if verbose:
        print("  SMI %#04x raised with buffer at %#x (%s); SMI_COUNT %s -> %s%s"
              % (sw8, own.phys, "ok" if rc == 0 else said, n0, n1,
                 "" if after != before else "; buffer unchanged"))
        if n0 is not None and n1 == n0:
            print("  the SMI count did not move: nothing was delivered")
    if buf is None:
        own.close()
    return before, after


SENTINEL = 0xDEADBEEFCAFEF00D
SMM_VARIABLE_GUID = "ED32D533-99E6-4209-9CC0-2D72CDD998A7"
GLOBAL_VARIABLE_GUID = "8BE4DF61-93CA-11D2-AA0D-00E098032B8C"
F_GET_VARIABLE = 1
F_GET_NEXT_NAME = 2
F_SET_VARIABLE = 3
F_QUERY_INFO = 4

EFI_ERRORS = {
    0: "SUCCESS", 1: "LOAD_ERROR", 2: "INVALID_PARAMETER", 3: "UNSUPPORTED",
    4: "BAD_BUFFER_SIZE", 5: "BUFFER_TOO_SMALL", 6: "NOT_READY", 7: "DEVICE_ERROR",
    8: "WRITE_PROTECTED", 9: "OUT_OF_RESOURCES", 14: "NOT_FOUND",
    15: "ACCESS_DENIED", 26: "SECURITY_VIOLATION",
}


def efi_status(v):
    if v == 0:
        return "SUCCESS"
    if v & (1 << 63):
        return "EFI_" + EFI_ERRORS.get(v & 0x3F, "ERROR(%#x)" % (v & 0x3F))
    return "%#x" % v


def var_request(function, name, guid, data=b"", attributes=0, data_size=None):
    """An EDK2 SMM_VARIABLE_COMMUNICATE request, as the SMM variable handler wants.

      SMM_VARIABLE_COMMUNICATE_HEADER { UINTN Function; EFI_STATUS ReturnStatus; }
      SMM_VARIABLE_COMMUNICATE_ACCESS_VARIABLE {
          EFI_GUID Guid; UINTN DataSize; UINTN NameSize; UINT32 Attributes;
          CHAR16 Name[]; <data follows the name> }
    """
    wname = name.encode("utf-16-le") + b"\0\0"
    if data_size is None:
        data_size = len(data)
    body = (guid_bytes(guid) + struct.pack("<QQI", data_size, len(wname), attributes)
            + wname + data)
    # ReturnStatus starts as a value no handler would leave behind, so an
    # untouched buffer cannot be mistaken for EFI_SUCCESS
    return struct.pack("<QQ", function, SENTINEL) + body, len(wname)


def var_reply(blob, namelen):
    """(ReturnStatus, Attributes, DataSize, Data) out of a reply buffer."""
    function, status = struct.unpack_from("<QQ", blob, 0)
    off = 16
    data_size, name_size, attrs = struct.unpack_from("<QQI", blob, off + 16)
    start = off + 16 + 8 + 8 + 4 + namelen
    return status, attrs, data_size, blob[start:start + min(data_size, 256)]


def variable(function, name, guid, data=b"", attributes=0, data_size=None, buf=None,
             show=True):
    req, namelen = var_request(function, name, guid, data, attributes, data_size)
    before, after = communicate(SMM_VARIABLE_GUID, req, reply=0x200, verbose=show,
                                buf=buf)
    body = after[24:]           # past the communicate header
    status, attrs, size, payload = var_reply(body, namelen)
    label = {1: "GetVariable", 2: "GetNextName", 3: "SetVariable",
             4: "QueryInfo"}.get(function, function)
    if show:
        if status == SENTINEL:
            print("  %-14s %-22s -> NO ANSWER (the sentinel is still there, so no "
                  "handler ran)" % (label, name))
        else:
            print("  %-14s %-22s -> %s  attributes %#x  size %d  data %s"
                  % (label, name, efi_status(status), attrs, size,
                     binascii.hexlify(payload[:32]).decode() or "(none)"))
    return status, attrs, size, payload


def vartest():
    """Read a few variables through SMM. Reads only - nothing is written."""
    own = OwnBuffer()
    print("SMM variable handler %s, buffer at %#x" % (SMM_VARIABLE_GUID, own.phys))
    for name, guid, size in (("SecureBoot", GLOBAL_VARIABLE_GUID, 1),
                             ("SetupMode", GLOBAL_VARIABLE_GUID, 1),
                             ("PK", GLOBAL_VARIABLE_GUID, 8),
                             ("Setup", "899407D7-99FE-43D8-9A21-79EC328CAC21", 8),
                             ("AMITSESetup", "C811FA38-42C8-4579-A9BB-60E94EDDFB34", 8)):
        variable(F_GET_VARIABLE, name, guid, data_size=size, buf=own)
    own.close()


# ------------------------------------------------------ the firmware's flash handler
#
# FlashSmiSmm registers a GUID-dispatched SMM handler that performs flash
# erase, program and update. It takes no arguments in the communicate message:
# everything is in a 0x98-byte block whose address the DXE half published in a
# volatile UEFI variable at boot, and which the SMM half cached. The handler
#
#   - refuses unless *(UINT32 *)block == 'FSMI'
#   - reads  UINT32 at 0x04  the memory-mapped flash address
#            UINT64 at 0x18  the length
#            UINT16 at 0x28  which operation
#            UINT32 at 0x90  the source buffer, which has to be below 4 GB
#   - writes EFI_STATUS to 0x20, zeroes the operation and stamps 0xB6B2ACB9
#     over the signature, which is how we know it ran
#
# The write happens in SMM, where the firmware sets BIOSWE and InSMM.STS
# itself, so BIOS Lock does not stand in the way.
FLASH_HANDLER_GUID = "4052ACA8-8D90-4F5A-BFE8-B895B164E482"
FSMI = 0x494D5346
FSMI_DONE = 0xB6B2ACB9
OP_ERASE = 0x4665          # "eF"
OP_UPDATE = 0x4675         # "uF"
OP_WRITE = 0x4677          # "wF"
OP_WRITE_DISABLE = 0x5764  # "dW"
OP_WRITE_ENABLE = 0x5765   # "eW"
BLOCK = 0x98
FLASH_WINDOW = 0xFF000000  # the chip is mapped here, 16 MB of it


def iomem_ranges(kinds=("Reserved", "ACPI Non-volatile Storage", "ACPI Tables")):
    """The firmware's reserved DRAM, and nothing else.

    "Reserved" in /proc/iomem covers both the firmware's own runtime memory and
    live MMIO - MMCONFIG, the APIC, the SPI controller, the flash window. Only
    the first is memory; reading the rest means reading hardware registers, so
    this keeps strictly to the reserved DRAM that sits just above the last
    stretch of System RAM, where the firmware's runtime pool lives.
    """
    rows, ram_top = [], 0
    with open("/proc/iomem") as f:
        for line in f:
            if line.startswith(" "):
                continue
            span, _, what = line.partition(":")
            what = what.strip()
            lo, _, hi = span.strip().partition("-")
            try:
                lo, hi = int(lo, 16), int(hi, 16) + 1
            except ValueError:
                continue
            if what == "System RAM" and hi <= 1 << 32:
                ram_top = max(ram_top, hi)
            rows.append((lo, hi, what))
    ceiling = ram_top + 32 * 1024 * 1024
    out = []
    for lo, hi, what in rows:
        if what not in kinds or hi - lo < 0x1000:
            continue
        if lo < 0x100000 or hi > ceiling or hi - lo > 64 * 1024 * 1024:
            continue
        out.append((lo, hi, what))
    return out


def scan_ranges(patterns, kinds=None):
    """Find each needle in the firmware's reserved memory. Read-only."""
    ranges = iomem_ranges(kinds) if kinds else iomem_ranges()
    hits = {name: [] for name, _ in patterns}
    for lo, hi, what in ranges:
        size = hi - lo
        try:
            f = os.open("/dev/mem", os.O_RDONLY)
        except OSError as e:
            print("  cannot open /dev/mem: %s" % e)
            return hits, ranges
        try:
            m = mmap.mmap(f, size, mmap.MAP_SHARED, mmap.PROT_READ, offset=lo)
        except Exception as e:
            os.close(f)
            print("  %#x-%#x (%s) cannot be mapped: %s" % (lo, hi, what, e))
            continue
        try:
            blob = m[:]
        finally:
            m.close()
            os.close(f)
        for name, needle in patterns:
            start = 0
            while True:
                i = blob.find(needle, start)
                if i < 0:
                    break
                hits[name].append(lo + i)
                start = i + 1
    return hits, ranges


def pool_candidates():
    """EDK2 pool headers for a runtime-data allocation the size of the block.

    AllocatePool puts a POOL_HEAD in front of every allocation: a 'phd0'
    signature, the total size, and the memory type. A runtime-data allocation
    just big enough for 0x98 bytes is almost certainly the one.
    """
    found = []
    for lo, hi, what in iomem_ranges():
        size = hi - lo
        try:
            f = os.open("/dev/mem", os.O_RDONLY)
            m = mmap.mmap(f, size, mmap.MAP_SHARED, mmap.PROT_READ, offset=lo)
        except Exception:
            continue
        try:
            blob = m[:]
        finally:
            m.close()
            os.close(f)
        start = 0
        while True:
            i = blob.find(b"phd0", start)
            if i < 0:
                break
            start = i + 4
            if i + 32 > len(blob):
                continue
            total, mtype = struct.unpack_from("<II", blob, i + 4)
            if mtype == 6 and BLOCK <= total <= BLOCK + 0x60:
                for data_off in (24, 32, 16):
                    found.append((lo + i + data_off, total, data_off))
    return found


VAR_NAME = "FlashSmiBuffer"


def flash_find():
    """Hunt for the handler's command block. Reads only.

    FlashSmiDxe published the block's address in a volatile UEFI variable
    called FlashSmiBuffer, and FlashSmiSmm cached what it read there. The
    variable has boot-service access only, so the OS cannot ask for it - but
    the volatile variable store is ordinary reserved memory, so its record can
    be found and read directly.
    """
    print("looking for the flash handler's command block in reserved memory")
    ranges = iomem_ranges()
    for lo, hi, what in ranges:
        print("  range %#011x-%#011x  %s  (%s)" % (lo, hi, util_human(hi - lo), what))
    namepats = [("name utf-16", VAR_NAME.encode("utf-16-le") + b"\0\0"),
                ("name ascii", VAR_NAME.encode() + b"\0")]
    nhits, _ = scan_ranges(namepats)
    found = []
    for label, needle in namepats:
        for a in nhits[label]:
            print("  %s record at %#x" % (label, a))
            win = read_phys((a - 0x80) & ~7, 0x180)
            if win is None:
                continue
            base = (a - 0x80) & ~7
            print("      %s" % binascii.hexlify(win).decode())
            for off in range(0, len(win) - 8, 8):
                v = struct.unpack_from("<Q", win, off)[0]
                if where(v) and 0x100000 < v < (1 << 40):
                    print("      qword at %#x = %#x (%s)" % (base + off, v, where(v)))
                    found.append(v)
    pats = [("handler GUID", guid_bytes(FLASH_HANDLER_GUID)),
            ("FSMI signature", struct.pack("<I", FSMI)),
            ("completion stamp", struct.pack("<I", FSMI_DONE))]
    hits, _ = scan_ranges(pats)
    for name, _ in pats:
        at = hits[name]
        print("  %-17s %d hit(s)%s" % (name, len(at),
                                       "".join(" %#x" % a for a in at[:12])))
    # the driver's image: the GUID sits at offset 0xc48 of FlashSmiDxe, and the
    # pointer it published is at offset 0x4f30 of the same image
    cands = []
    for a in hits["handler GUID"]:
        base = a - 0xC48
        print("  FlashSmiDxe image at %#x" % base)
        # gST and gBS are stored at entry, so a live image has them and a plain
        # copy of the file on disk does not
        for off, what in ((0x4F30, "FlashSmiBuffer pool pointer"),
                          (0x4F38, "FLASH protocol"),
                          (0x4F50, "gST"), (0x4F58, "gST"), (0x4F60, "gBS"),
                          (0x4F68, "gRT"), (0x5050, "gST"), (0x5058, "gBS"),
                          (0x5060, "gRT")):
            blob = read_phys(base + off, 8)
            if blob is None:
                continue
            val = struct.unpack("<Q", blob)[0]
            print("      +%#06x %-28s %#018x %s"
                  % (off, what, val, where(val) or ""))
            if off == 0x4F30 and 0x1000 < val < (1 << 48):
                cands.append(val)
    pools = pool_candidates()
    for addr, total, off in pools:
        print("  runtime pool of %#x bytes -> block could be at %#x (data +%d)"
              % (total, addr, off))
        cands.append(addr)
    cands.extend(found)
    seen = []
    for a in cands:
        if a not in seen:
            seen.append(a)
    print("CANDIDATES %s" % " ".join("%#x" % a for a in seen))
    return seen


def read_phys(addr, n):
    page = addr & ~(PAGE - 1)
    off = addr - page
    span = ((off + n + PAGE - 1) // PAGE) * PAGE
    try:
        f = os.open("/dev/mem", os.O_RDONLY)
    except OSError:
        return None
    try:
        m = mmap.mmap(f, span, mmap.MAP_SHARED, mmap.PROT_READ, offset=page)
    except Exception:
        os.close(f)
        return None
    try:
        return m[off:off + n]
    finally:
        m.close()
        os.close(f)


def util_human(n):
    for unit in ("B", "KB", "MB"):
        if n < 1024 or unit == "MB":
            return "%.0f %s" % (n, unit)
        n /= 1024.0


# ------------------------------------------------------ the firmware's NVRAM handler
#
# NvramSmm registers a GUID-dispatched handler that, unlike the flash one,
# takes every parameter in the buffer we hand it. The first eight bytes are the
# command going in and the EFI_STATUS coming back, which makes a call easy to
# tell apart from a dispatch that found nobody.
#
#   0  SetVariable        guid, attributes, name, data
#   1  GetNextVariableName
#   2  (takes the whole buffer)
#   3  QueryVariableInfo  attributes in, three sizes out, buffer exactly 0x28
#   4  look a variable up by name
#   5  sets an internal flag - left alone
#
# This is the way in. The firmware's own NVRAM code does the flash write, in
# SMM, where it sets BIOSWE and InSMM.STS for itself, so BIOS Lock is no
# obstacle: we do not write the flash at all, we ask the firmware to.
NVRAM_HANDLER_GUID = "45AC8863-E3FA-4A38-A23C-00BCD10CBD50"
NV_SET_VARIABLE = 0xC000000000000000
NV_GET_NEXT_NAME = 0xC000000000000001
NV_QUERY_INFO = 0xC000000000000003
NV_FIND = 0xC000000000000004

EFI_VARIABLE_NON_VOLATILE = 1
EFI_VARIABLE_BOOTSERVICE_ACCESS = 2
EFI_VARIABLE_RUNTIME_ACCESS = 4


def nv_call(payload, reply=0x400, buf=None, show=True, what=""):
    """One NVRAM-handler call. Returns (status, the reply buffer)."""
    before, after = communicate(NVRAM_HANDLER_GUID, payload, reply=reply,
                                verbose=False, buf=buf)
    body = after[24:24 + len(payload)]
    sent = struct.unpack_from("<Q", payload, 0)[0]
    got = struct.unpack_from("<Q", body, 0)[0]
    if got == sent:
        if show:
            print("  %-22s NO ANSWER (the command word came back unchanged)" % what)
        return None, body
    if show:
        print("  %-22s %s" % (what, efi_status(got)))
    return got, body


def nv_query_info(attributes=7, buf=None):
    """QueryVariableInfo: how much variable room there is. A read."""
    p = struct.pack("<QIIQQQ", NV_QUERY_INFO, attributes, 0, 0, 0, 0)
    assert len(p) == 0x28
    status, body = nv_call(p, reply=0x80, buf=buf,
                           what="QueryVariableInfo(%#x)" % attributes)
    if status == 0:
        mx, rem, mxvar = struct.unpack_from("<QQQ", body, 0x10)
        print("      store %d bytes, %d free, biggest variable %d" % (mx, rem, mxvar))
    return status


def nv_get_next(name="", guid="00000000-0000-0000-0000-000000000000", room=0x200,
                buf=None, show=True):
    """GetNextVariableName. A read, and it proves the handler really works."""
    wname = name.encode("utf-16-le") + b"\0\0"
    wname += b"\0" * (room - len(wname))
    # the handler wants the name at 0x20, right after the GUID at 0x10
    p = struct.pack("<QQ", NV_GET_NEXT_NAME, len(wname)) + guid_bytes(guid) + wname
    status, body = nv_call(p, reply=0x20 + room, buf=buf, show=show,
                           what="GetNextVariableName")
    if status != 0:
        return status, None, None
    size = struct.unpack_from("<Q", body, 8)[0]
    g = guid_text(body[0x10:0x20])
    nm = body[0x20:0x20 + min(size, room)].decode("utf-16-le", "replace").split("\0")[0]
    return status, nm, g


def nv_set(name, guid, attributes, data, buf=None, show=True):
    """SetVariable, done by the firmware in SMM."""
    wname = name.encode("utf-16-le") + b"\0\0"
    p = (struct.pack("<Q", NV_SET_VARIABLE) + guid_bytes(guid)
         + struct.pack("<II", attributes, 0)
         + struct.pack("<QQ", len(wname), len(data)) + wname + data)
    status, body = nv_call(p, reply=len(p) + 0x20, buf=buf, show=show,
                           what="SetVariable %s (%d bytes)" % (name, len(data)))
    return status


def triggertest():
    """Does the inline-assembly trigger raise an SMI at all? Safe either way.

    QueryVariableInfo is a read, and this channel takes its buffer from the
    pointer the ACPI table names rather than from RBX and RCX, so raising it
    through the helper's register-setting path is harmless - and if the
    firmware answers, that path demonstrably raises SMIs. That is the one thing
    that needs settling before anything is pointed at SmiFlash again, and it
    also says whether MSR_SMI_COUNT is worth believing.
    """
    own = OwnBuffer()
    try:
        for via in ("outb", "smi"):
            print("=== trigger: %s ===" % via)
            p = struct.pack("<QIIQQQ", NV_QUERY_INFO, 7, 0, 0, 0, 0)
            n0 = smi_count()
            before, after = communicate(NVRAM_HANDLER_GUID, p, reply=0x80,
                                        verbose=True, buf=own, via=via)
            n1 = smi_count()
            body = after[24:24 + len(p)]
            got = struct.unpack_from("<Q", body, 0)[0]
            answered = got != NV_QUERY_INFO
            print("    MSR_SMI_COUNT %s -> %s" % (n0, n1))
            print("    firmware answered: %s%s"
                  % (answered, "  (%s)" % efi_status(got) if answered else ""))
            if answered and got == 0:
                mx, rem, mxvar = struct.unpack_from("<QQQ", body, 0x10)
                print("    store %d bytes, %d free" % (mx, rem))
    finally:
        own.close()


def nvtest():
    """Prove the NVRAM handler answers, with reads only."""
    own = OwnBuffer()
    sw8, ptr, addr = buffer_address()[:3]
    print("NVRAM handler %s" % NVRAM_HANDLER_GUID)
    print("pointer at %#x, our buffer at %#x, SW SMI %#04x" % (ptr, own.phys, sw8))
    nv_query_info(7, buf=own)
    nv_query_info(EFI_VARIABLE_BOOTSERVICE_ACCESS, buf=own)
    print("  walking the variable store:")
    name, guid = "", "00000000-0000-0000-0000-000000000000"
    for i in range(400):
        status, name, guid = nv_get_next(name, guid, buf=own, show=False)
        if status is None:
            print("      no answer")
            break
        if status != 0:
            print("      %s" % efi_status(status))
            break
        print("      %-30s %s" % (name, guid))
    own.close()


DVH_GUID = "7B9D4C11-6A2E-4F08-9C3D-5E1A2B8D7F60"


def nvprobe(value=None):
    """Write one harmless variable of our own through SMM.

    If this comes back EFI_SUCCESS and the bytes then turn up in a fresh read of
    the chip, the firmware has programmed the SPI flash on our behalf while
    BIOS Lock was on, which is the whole question.
    """
    own = OwnBuffer()
    blob = binascii.unhexlify(value) if value else struct.pack("<Q", 0x4448565F424F5250)
    attrs = (EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS
             | EFI_VARIABLE_RUNTIME_ACCESS)
    print("writing DvhProbe = %s, attributes %#x, through the firmware's SMM handler"
          % (binascii.hexlify(blob).decode(), attrs))
    status = nv_set("DvhProbe", DVH_GUID, attrs, blob, buf=own)
    own.close()
    if status == 0:
        print("MARKER %s" % binascii.hexlify(blob).decode())
    return status


def nvdelete(name, guid=None):
    """Delete a variable: SetVariable with no data, as UEFI defines it."""
    own = OwnBuffer()
    attrs = (EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS
             | EFI_VARIABLE_RUNTIME_ACCESS)
    status = nv_set(name, guid or DVH_GUID, attrs, b"", buf=own)
    own.close()
    return status


def sweep(path=None):
    """Ask every candidate GUID in turn and say which ones answer.

    A handler that is not registered leaves the buffer exactly as it was, so a
    changed buffer is the signal. The request carries a 16-byte body of zeros,
    which a handler that validates its input rejects harmlessly; the point is
    only to find out which GUIDs are there.
    """
    if path:
        names = []
        with open(path) as f:
            for line in f:
                line = line.split("#")[0].strip()
                if not line:
                    continue
                guid, _, label = line.partition(" ")
                names.append((label.strip() or "?", guid))
    else:
        names = KNOWN
    own = OwnBuffer()
    sw8, ptr, addr = buffer_address()[:3]
    print("sweeping %d GUIDs: SW SMI %#04x, pointer %#x, buffer %#x"
          % (len(names), sw8, ptr, own.phys))
    answered = []
    for label, guid in names:
        try:
            before, after = communicate(guid, b"\0" * 16, reply=0x80,
                                        verbose=False, buf=own)
        except Exception as e:
            print("  %-26s %s  ERROR %s" % (label, guid, e))
            continue
        if after == before:
            print("  %-26s %s  no answer" % (label, guid))
            continue
        body = after[24:]
        print("  %-26s %s  ANSWERED  %s" % (label, guid,
                                            binascii.hexlify(body[:24]).decode()))
        answered.append((label, guid))
    own.close()
    print("ANSWERED %d of %d" % (len(answered), len(names)))
    for label, guid in answered:
        print("  %s  %s" % (guid, label))


def probe():
    """Ask for a GUID nobody can have registered, then for the known ones."""
    sw8, ptr, addr = buffer_address()[:3]
    own = OwnBuffer()
    print("pointer at %#x (holds %#x now), our buffer at %#x, SW SMI %#04x, port 0xB2"
          % (ptr, addr, own.phys, sw8))
    print("=== a GUID nobody registered: this is only a dispatch lookup that misses")
    before, after = communicate("DEADBEEF-0000-0000-0000-000000000000",
                                b"\x00" * 16, buf=own)
    print("     sent: %s" % binascii.hexlify(before[:40]).decode())
    print("     back: %s" % binascii.hexlify(after[:40]).decode())
    own.close()


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "info"
    if cmd == "info":
        info()
    elif cmd == "probe":
        probe()
    elif cmd == "call":
        data = binascii.unhexlify(sys.argv[3]) if len(sys.argv) > 3 else b""
        before, after = communicate(sys.argv[2], data)
        print("before: %s" % binascii.hexlify(before[:96]).decode())
        print("after:  %s" % binascii.hexlify(after[:96]).decode())
    elif cmd == "vartest":
        vartest()
    elif cmd == "getvar":
        # getvar <name> [guid] [size]
        name = sys.argv[2]
        guid = sys.argv[3] if len(sys.argv) > 3 else GLOBAL_VARIABLE_GUID
        size = int(sys.argv[4]) if len(sys.argv) > 4 else 64
        variable(F_GET_VARIABLE, name, guid, data_size=size)
    elif cmd == "setvar":
        # setvar <name> <guid> <attributes> <hex data>
        name, guid = sys.argv[2], sys.argv[3]
        attrs = int(sys.argv[4], 0)
        blob = binascii.unhexlify(sys.argv[5]) if len(sys.argv) > 5 else b""
        variable(F_SET_VARIABLE, name, guid, data=blob, attributes=attrs)
    elif cmd == "sweep":
        sweep(sys.argv[2] if len(sys.argv) > 2 else None)
    elif cmd == "find":
        flash_find()
    elif cmd == "trigger":
        triggertest()
    elif cmd == "nvtest":
        nvtest()
    elif cmd == "nvprobe":
        raise SystemExit(0 if nvprobe(sys.argv[2] if len(sys.argv) > 2 else None) == 0 else 1)
    elif cmd == "nvdelete":
        nvdelete(sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else None)
    elif cmd == "nvset":
        # nvset <name> <guid> <attributes> <hex data>
        own = OwnBuffer()
        nv_set(sys.argv[2], sys.argv[3], int(sys.argv[4], 0),
               binascii.unhexlify(sys.argv[5]) if len(sys.argv) > 5 else b"", buf=own)
        own.close()
    elif cmd == "nvsetfile":
        # nvsetfile <name> <guid> <attributes> <file>
        own = OwnBuffer()
        with open(sys.argv[5], "rb") as f:
            blob = f.read()
        nv_set(sys.argv[2], sys.argv[3], int(sys.argv[4], 0), blob, buf=own)
        own.close()
    else:
        raise SystemExit(__doc__)
