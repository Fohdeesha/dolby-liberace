"""Put current CPU microcode into a unit's BIOS, as safely as that can be done.

The BIOS these units shipped with carries microcode **revision 0xC2, dated
2017-11-16** for the i3-6100U (CPUID 0x406E3). Intel's current revision for that
part is **0xF0, dated 2021-11-12** - four years and a long list of errata and
security fixes apart.

### Why this can be done at all

Three things about the layout make it tractable, all read from the image rather
than assumed:

  * the CPU finds microcode at reset through the **FIT**, whose pointer sits 64
    bytes from the end of the image. The microcode entries carry **size 0**,
    which means "take the size from the update's own header" - so a replacement
    of a different size needs no size field changed;
  * the FIT entries' checksum byte is only meaningful when the C_V bit is set,
    and on this firmware it is not, so repointing an entry is just writing an
    address;
  * the microcode volume runs 0xdd0000-0xea0000 and has about **459 KB of
    erased space** in it. A new blob goes *there*, which makes the write a plain
    page program with **no erase** - the safest thing flash can be asked to do.

Only the one 4 KB block holding the FIT has to be erased and rewritten.

### Why it is not a brick if it goes wrong

If the FIT entry points at something that is not a valid update, the processor
**skips it** and runs on the microcode in its own ROM. The board still boots; it
is simply unpatched. That is the whole reason to prefer repointing the FIT over
overwriting the blob in place: the failure mode is "no update", not "no boot".

### The honest alternative

Linux loads microcode itself at every boot, from `intel-microcode`, and that is
**better** for a box that is going to run Linux: always current, no flash write,
nothing to undo. Debian ships this exact revision as
`/usr/lib/firmware/intel-ucode/06-4e-03.initramfs`. Updating the BIOS is worth
it for what runs *before* the OS, and for an OS that does not load microcode at
all.
"""
import struct

from . import log

FLASH = 16 * 1024 * 1024
FIT_PTR_FROM_END = 0x40
UCODE_FV = (0xDD0000, 0xEA0000)
BLOCK = 0x1000
TYPE_MICROCODE = 1
TYPE_SKIP = 0x7F


class MicrocodeError(Exception):
    """This image is not something we know how to update."""


class AlreadyCurrent(MicrocodeError):
    """Nothing to do: the BIOS already has this revision or a newer one.

    A subclass, so a caller that does not care still treats it as "no", and the
    one-button flow can treat it as "fine, carry on".
    """


def base_of(size=FLASH):
    """Images are mapped just below 4 GiB, so an address converts by subtraction."""
    return 0x100000000 - size


def to_offset(addr, size=FLASH):
    b = base_of(size)
    return addr - b if addr >= b else addr


def to_address(off, size=FLASH):
    return base_of(size) + off


# ---- microcode updates -------------------------------------------------
def _sum32(blob):
    total = 0
    for i in range(0, len(blob) - len(blob) % 4, 4):
        total = (total + struct.unpack_from("<I", blob, i)[0]) & 0xFFFFFFFF
    return total


def parse_update(buf, off=0):
    """One microcode update's header, or None if there is not one here."""
    if off + 48 > len(buf):
        return None
    hv, rev, date, sig, csum, lv, pf, dsize, tsize = struct.unpack_from("<9I", buf, off)
    if hv != 1 or lv != 1:
        return None
    data = dsize or 2000
    total = tsize or 2048
    if total < 48 + data or total % 4 or off + total > len(buf):
        return None
    if _sum32(bytes(buf[off:off + total])) != 0:
        return None
    return {
        "offset": off, "rev": rev, "sig": sig, "pf": pf, "total": total,
        "date": "%04x-%02x-%02x" % (date & 0xFFFF, (date >> 24) & 0xFF,
                                    (date >> 16) & 0xFF),
    }


def updates_in(buf):
    """Every checksum-valid update in a buffer, scanned on 16-byte boundaries."""
    out = []
    off = 0
    while off + 48 <= len(buf):
        if struct.unpack_from("<I", buf, off)[0] == 1:
            u = parse_update(buf, off)
            if u:
                out.append(u)
                off += u["total"]
                continue
        off += 16
    return out


def read_blob(path):
    """A microcode file, which must hold exactly one update for one CPU."""
    with open(path, "rb") as f:
        blob = f.read()
    found = updates_in(blob)
    if not found:
        raise MicrocodeError("%s holds no microcode update with a valid checksum" % path)
    if len(found) != 1 or found[0]["offset"] != 0 or found[0]["total"] != len(blob):
        raise MicrocodeError("%s holds %d updates; this wants a file with exactly one"
                             % (path, len(found)))
    return blob, found[0]


# ---- the FIT -----------------------------------------------------------
def fit_offset(img):
    ptr = struct.unpack_from("<Q", img, len(img) - FIT_PTR_FROM_END)[0] & 0xFFFFFFFF
    off = to_offset(ptr, len(img))
    if not (0 <= off <= len(img) - 32):
        raise MicrocodeError("the FIT pointer %#010x is not inside the image" % ptr)
    if bytes(img[off:off + 8]) != b"_FIT_   ":
        raise MicrocodeError("no FIT signature at %#09x" % off)
    return off


def fit_entries(img):
    off = fit_offset(img)
    count = struct.unpack_from("<I", img, off + 8)[0] & 0xFFFFFF
    if not 1 <= count <= 1000:
        raise MicrocodeError("the FIT claims %d entries" % count)
    out = []
    for i in range(count):
        e = off + 16 * i
        out.append({
            "index": i, "at": e,
            "addr": struct.unpack_from("<Q", img, e)[0],
            "size": struct.unpack_from("<I", img, e + 8)[0] & 0xFFFFFF,
            "ver": struct.unpack_from("<H", img, e + 12)[0],
            "type": img[e + 14] & 0x7F,
            "cv": bool(img[e + 14] & 0x80),
        })
    return out


def microcode_entries(img):
    return [e for e in fit_entries(img) if e["type"] == TYPE_MICROCODE]


def describe(img):
    """What microcode this image carries, and what the FIT says about it."""
    out = []
    for e in microcode_entries(img):
        off = to_offset(e["addr"] & 0xFFFFFFFF, len(img))
        u = parse_update(img, off) if 0 <= off < len(img) else None
        out.append({"entry": e, "offset": off, "update": u})
    return out


# ---- free space --------------------------------------------------------
def free_runs(img, lo, hi, least=BLOCK):
    """Runs of erased flash in [lo, hi), as (start, length)."""
    runs = []
    start = None
    for i in range(lo, hi):
        if img[i] == 0xFF:
            if start is None:
                start = i
        elif start is not None:
            if i - start >= least:
                runs.append((start, i - start))
            start = None
    if start is not None and hi - start >= least:
        runs.append((start, hi - start))
    return runs


def nvram_ranges(img):
    """Where this image keeps its NVRAM stores, so the blob never lands in one.

    `UCODE_FV` is the one window in this module that is not read off the image,
    and erased bytes inside an NVRAM store are not spare space - they are the
    room the firmware writes its next variable into. On this firmware the two
    are nowhere near each other; on a build that moved either, programming the
    blob into a variable store would be a corruption nothing would notice until
    the firmware needed that room.
    """
    from . import biosfix
    try:
        return [(lo, hi) for _, lo, hi in biosfix.find_nvram_stores(bytearray(img))]
    except Exception as e:
        # Not swallowed. This is the guard that keeps the blob out of a
        # variable store; one that returns [] because something raised is a
        # guard that has quietly stopped guarding.
        raise MicrocodeError(
            "could not work out where this image keeps its NVRAM stores (%s), "
            "so there is no saying whether the microcode would land in one" % e)


def place(img, need, lo=UCODE_FV[0], hi=UCODE_FV[1], align=BLOCK):
    """A block-aligned offset with `need` erased bytes, inside the given range.

    Blank space is the whole point: programming erased flash sets bits only, so
    no erase is needed and an interrupted write leaves a blob that simply fails
    its checksum - which the processor skips.
    """
    keep_out = nvram_ranges(img)
    for start, length in free_runs(img, lo, hi, least=need):
        first = (start + align - 1) // align * align
        if first + need > start + length:
            continue
        clash = [(a, b) for a, b in keep_out if first < b and a < first + need]
        if clash:
            raise MicrocodeError(
                "the only erased space in %#09x-%#09x big enough for the "
                "microcode is inside an NVRAM store (%#09x-%#09x), which is "
                "the room the firmware writes its own variables into - so "
                "nothing is being written"
                % (lo, hi, clash[0][0], clash[0][1]))
        return first
    raise MicrocodeError("no %d bytes of erased space in %#09x-%#09x to put it in"
                         % (need, lo, hi))


# ---- the change --------------------------------------------------------
def _already_there(img, blob, info, lo=UCODE_FV[0], hi=UCODE_FV[1]):
    """A block-aligned copy of this update already on the chip, or None.

    Checked by its own header and checksum, not by comparing bytes, so a copy
    written by an earlier attempt counts whatever else has moved.
    """
    for off in range(lo, hi - len(blob) + 1, BLOCK):
        if struct.unpack_from("<I", img, off)[0] != 1:
            continue
        u = parse_update(img, off)
        if (u and u["sig"] == info["sig"] and u["rev"] == info["rev"]
                and u["total"] == len(blob)):
            return off
    return None


def _plan_for(img, blob, info, where):
    """The plan for a blob that is already where it is going to stay."""
    present = describe(img)
    mine = [p for p in present
            if p["update"] and p["update"]["sig"] == info["sig"]
            and p["offset"] != where]
    target = mine[0] if mine else describe(img)[0]
    return {
        "old": target["update"],
        "new": dict(info),
        "entry_index": target["entry"]["index"],
        "entry_at": target["entry"]["at"],
        "blob_at": where,
        "blob_len": len(blob),
        "writes": [(where, len(blob)), (target["entry"]["at"], 8)],
        "erase_blocks": [target["entry"]["at"] // BLOCK * BLOCK],
        "no_erase_needed_for_blob": True,
        "reused": True,
    }


def plan(img, blob, info, at=None):
    """What would change, without changing anything.

    Returns a dict describing it, including the exact byte ranges, so the caller
    can write only those and verify only those.
    """
    if len(img) != FLASH:
        raise MicrocodeError("not a 16 MB image")
    present = describe(img)
    mine = [p for p in present
            if p["update"] and p["update"]["sig"] == info["sig"]]
    if not mine:
        raise MicrocodeError("this BIOS carries no microcode for CPUID %#07x, so there "
                             "is nothing to bring up to date" % info["sig"])
    if len(mine) > 1:
        raise MicrocodeError("this BIOS carries %d updates for CPUID %#07x; refusing to "
                             "guess which one the CPU uses" % (len(mine), info["sig"]))
    target = mine[0]
    old = target["update"]

    if old["rev"] >= info["rev"]:
        raise AlreadyCurrent(
            "the BIOS already has revision %#06x for CPUID %#07x (%s), and the update "
            "offered is %#06x - so there is nothing to do"
            % (old["rev"], old["sig"], old["date"], info["rev"]))
    if old["pf"] & info["pf"] == 0:
        raise MicrocodeError("the offered update is for platform flags %#04x and this "
                             "BIOS wants %#04x" % (info["pf"], old["pf"]))

    if at is not None:
        where = at
    else:
        # A copy of this exact update already on the chip is reused rather
        # than placed again. Without this, every run whose FIT write failed
        # put another 106,496-byte copy in the next erased run it found, and
        # four of them filled the volume's free space with copies.
        where = _already_there(img, blob, info)
        if where is not None:
            log.info("this exact microcode is already at %#09x from an earlier "
                     "attempt, so it is reused rather than written again"
                     % where)
            return _plan_for(img, blob, info, where)
        where = place(img, len(blob))
    if any(img[i] != 0xFF for i in range(where, where + len(blob))):
        raise MicrocodeError("%#09x is not erased for %d bytes" % (where, len(blob)))

    entry_at = target["entry"]["at"]
    return {
        "old": old,
        "new": dict(info),
        "entry_index": target["entry"]["index"],
        "entry_at": entry_at,
        "blob_at": where,
        "blob_len": len(blob),
        "writes": [(where, len(blob)), (entry_at, 8)],
        "erase_blocks": [entry_at // BLOCK * BLOCK],
        "no_erase_needed_for_blob": True,
    }


def apply(img, blob, info, at=None):
    """The updated image and the plan it followed. Checks its own work."""
    p = plan(img, blob, info, at)
    out = bytearray(img)
    out[p["blob_at"]:p["blob_at"] + len(blob)] = blob
    struct.pack_into("<Q", out, p["entry_at"], to_address(p["blob_at"], len(img)))

    # Everything it claims to have changed, and nothing else - checked on the
    # gaps between the allowed ranges rather than by walking 16 MB one byte at
    # a time in Python, which is the same answer several seconds sooner.
    prev = 0
    for start, length in sorted(p["writes"]):
        if bytes(out[prev:start]) != bytes(img[prev:start]):
            raise MicrocodeError("the rebuild changed bytes it did not mean to")
        prev = max(prev, start + length)
    if bytes(out[prev:]) != bytes(img[prev:]):
        raise MicrocodeError("the rebuild changed bytes it did not mean to")

    # and the result has to describe itself correctly
    after = describe(bytes(out))
    got = [a for a in after if a["offset"] == p["blob_at"]]
    if not got or not got[0]["update"]:
        raise MicrocodeError("the FIT does not point at a valid update afterwards")
    if got[0]["update"]["rev"] != info["rev"]:
        raise MicrocodeError("the update at the new address is not the one offered")
    return bytes(out), p


def report(p):
    log.info("CPUID %#07x" % p["new"]["sig"])
    log.info("  in the BIOS now   revision %#06x  %s  %d bytes at %#09x"
             % (p["old"]["rev"], p["old"]["date"], p["old"]["total"], p["old"]["offset"]))
    log.info("  being put in      revision %#06x  %s  %d bytes at %#09x"
             % (p["new"]["rev"], p["new"]["date"], p["blob_len"], p["blob_at"]))
    log.info("  FIT entry %d at %#09x repointed to %#010x"
             % (p["entry_index"], p["entry_at"], to_address(p["blob_at"])))
    log.info("  the new blob goes into erased space, so only the 4 KB block holding "
             "the FIT needs erasing")
    log.info("  if it ever fails to load, the processor runs on its own ROM microcode "
             "and the board still boots")
