"""Work out what to change in a unit's own BIOS image, and check every step.

Carried over from the hand-driven `fix/dolby_fix.py` with three changes: it
raises instead of calling SystemExit, so a failure can be reported in a window
rather than killing the process; the UEFITool binaries are found per platform
through `blobs`; and `print` goes through the log.

Every change in nvram mode only clears bits, so writing it needs no erase. Full
mode also rebuilds two modules in the DXE volume, which does need one - and
because the volume is LZMA compressed, a one-byte change inside a module
re-emits the whole compressed section: measured 2.17 MB over 8648 runs between
`jon_nvfix.bin` and `jon_fullfix.bin`. That is why full mode is a different
class of risk from nvram mode, and why nothing is rebooted until every written
byte has been read back and compared.
"""
import argparse, hashlib, os, shutil, struct, subprocess, sys, tempfile, uuid

from . import blobs, util


class FixError(Exception):
    """The image is not what this tool knows how to patch."""


class AlreadyFull(FixError):
    """The DXE modules on this image are already the rebuilt ones.

    A FixError so that anything which only cares about "it did not build" still
    catches it, and its own type so the thing that does care can tell the
    difference between work already done and work that cannot be done.
    """


NVRAM_FS_GUID = uuid.UUID("FA4974FC-AF1D-4E5D-BDC5-DACD6D27BAEC").bytes_le
NVAR_FILE_GUID = uuid.UUID("CEF5B9A3-476D-497F-9FDC-E98143E0422C").bytes_le
STOCK_ADMIN_HASH = bytes.fromhex("3350a1792864de2eb4d4452044b7bdefc826e4d5")

AMITSE_GUID = "B1DA0ADF-4F77-4070-A88E-BFFE1C60529A"
SETUP_GUID = "899407D7-99FE-43D8-9A21-79EC328CAC21"

# The length each record has on the firmware this tool was built against, and
# which it has to have for the offsets inside it to mean anything. A record
# that matches by name and not by length is a different build's, and the one
# thing that must never happen then is editing it anyway: the bytes at those
# offsets would be something else entirely. It is skipped and counted, because
# skipping it in silence is what made an untouched unit read as already fixed.
RECORD_LENGTHS = {"Setup": 0x104F, "AMITSESetup": 0x8D, "SecureBootSetup": 7}

# Variables that hold TPM state. Nothing here may be modified: the rootfs key for the
# eMMC lives in the TPM's own NV (index 0x1d01b72) and a clear would destroy it.
TPM_VARS = ("TPMPERBIOSFLAGS", "AMITCGPPIVAR", "TpmServFlags", "TcgInternalSyncFlag")

GLOBAL_GUID = uuid.UUID("8BE4DF61-93CA-11D2-AA0D-00E098032B8C").bytes_le
STORE_FLAG = 0x8F
STORE_LIVE = 0xF0

FULL_SCREEN_LOGO = 0x8C
SETUP_PROMPT_SECONDS = 5
FREE_RESERVE = 0x100


def diff_span(a, b, block=0x1000):
    """(first, last) offsets where two equal-length buffers differ.

    (None, None) when they are identical. Block-at-a-time, because the two
    places that wanted this walked 16 MB in a Python `for i in range(len(img))`
    - about three seconds each, twice in every full-mode run, for two numbers.
    """
    n = len(a)
    lo = hi = None
    for i in range(0, n, block):
        j = min(i + block, n)
        if a[i:j] != b[i:j]:
            for k in range(i, j):
                if a[k] != b[k]:
                    lo = k
                    break
            break
    if lo is None:
        return None, None
    for i in range(((n - 1) // block) * block, -1, -block):
        j = min(i + block, n)
        if a[i:j] != b[i:j]:
            for k in range(j - 1, i - 1, -1):
                if a[k] != b[k]:
                    hi = k
                    break
            break
    return lo, hi


def u16(b, o): return struct.unpack_from("<H", b, o)[0]
def u24(b, o): return b[o] | (b[o + 1] << 8) | (b[o + 2] << 16)


def entry_layout(buf, o):
    size = u16(buf, o + 4)
    nxt = u24(buf, o + 6)
    attr = buf[o + 9]
    p = o + 10
    name = None
    # Both name reads are bounded by the record's own size. Unbounded, a
    # damaged record's name ran to wherever the next zero happened to be -
    # through the record after it, and in the UTF-16 case off the end of
    # the image.
    end = min(o + size, len(buf))
    if not attr & 0x08:
        p += 16 if attr & 0x04 else 1
        if attr & 0x02:
            e = buf.find(b"\0", p, end)
            if e < 0:
                e = end
            name = buf[p:e].decode("ascii", "replace")
            p = e + 1
        else:
            e = p
            while e + 2 <= end and buf[e:e + 2] != b"\0\0":
                e += 2
            name = buf[p:e].decode("utf-16le", "replace")
            p = e + 2
    return size, nxt, attr, name, p, o + size


def walk(buf, start, end):
    o = start
    while o + 10 <= end and buf[o:o + 4] == b"NVAR":
        size = u16(buf, o + 4)
        if size < 10 or o + size > end:
            break
        yield o
        o += size


def chain(buf, o, end):
    seen = []
    while True:
        seen.append(o)
        nxt = u24(buf, o + 6)
        if nxt in (0xFFFFFF, 0) or o + nxt >= end or buf[o + nxt:o + nxt + 4] != b"NVAR":
            return seen
        o = o + nxt


def find_nvram_stores(img):
    stores = []
    for vo in range(0, len(img), 0x10000):
        if img[vo + 0x28:vo + 0x2C] != b"_FVH":
            continue
        hlen = u16(img, vo + 0x30)
        fo = img.find(NVAR_FILE_GUID, vo + hlen, vo + 0x400)
        if fo < 0 or (fo - vo) % 8 or img[fo + 0x18:fo + 0x1C] != b"NVAR":
            continue
        fsize = u24(img, fo + 0x14)
        stores.append((vo, fo + 0x18, fo + fsize))
    return stores


def live_store(img, stores):
    live = [st for st in stores if img[st[0] + STORE_FLAG] == STORE_LIVE]
    return live[0] if len(live) == 1 else None


def guid_table(img, lo, hi):
    table = []
    k = hi - 16
    while k >= lo and img[k:k + 16] != b"\xff" * 16:
        table.append(bytes(img[k:k + 16]))
        k -= 16
    return table, k + 16


def _is_global(img, o, attr, table):
    if attr & 0x04:
        return bytes(img[o + 10:o + 26]) == GLOBAL_GUID
    gi = img[o + 10]
    return gi < len(table) and table[gi] == GLOBAL_GUID


def _timeout_value(img, o, hi):
    last = chain(img, o, hi)[-1]
    _, _, _, _, ds, de = entry_layout(img, last)
    return u16(img, ds) if de - ds == 2 else None


def find_timeout(img, store):
    """(live head or None, live seconds, default seconds, end of entries, GUID table)."""
    vo, s, e = store
    table, _ = guid_table(img, s, e)
    head = live = default = None
    end = s
    for o in walk(img, s, e):
        size, nxt, attr, name, ds, de = entry_layout(img, o)
        end = o + size
        if name == "StdDefaults" and not attr & 0x10:
            dtable, _ = guid_table(img, ds, de)
            for d in walk(img, ds, de):
                _, _, da, dn, _, _ = entry_layout(img, d)
                if dn == "Timeout" and _is_global(img, d, da, dtable):
                    default = _timeout_value(img, d, de)
            continue
        if (name == "Timeout" and attr & 0x80 and not attr & 0x08
                and _is_global(img, o, attr, table)):
            head = o
            live = _timeout_value(img, o, e)
    return head, live, default, end, table


def timeout_entry(guid_index, seconds):
    name = b"Timeout\0"
    return (b"NVAR" + struct.pack("<H", 10 + 1 + len(name) + 2) + b"\xff\xff\xff"
            + bytes([0x83, guid_index]) + name + struct.pack("<H", seconds))


def patch_nvram(img, keep_bios_lock, keep_pk, append=True):
    counts = {"AMITSESetup": 0, "SecureBootSetup": 0, "Setup.BiosLock": 0,
              "stock_hash_cleared": 0, "PK.invalidated": 0, "FactoryKeyProvision": 0,
              "PK.entries": 0, "PK.valid": 0, "FullScreenLogo": 0,
              "Timeout.added": 0,
              # records this build lays out differently, which the fix cannot
              # reach into and does not pretend to have
              "other_length": 0}
    log = []
    touched = set()
    extra = set()
    last = []

    def put(off, val, is_extra=False):
        if img[off] != val:
            touched.add(off)
            if is_extra:
                extra.add(off)
            img[off] = val

    def handle(start, end, depth):
        for o in walk(img, start, end):
            size, nxt, attr, name, dstart, dend = entry_layout(img, o)
            if name == "StdDefaults" and not attr & 0x10:
                handle(dstart, dend, depth + 1)
                continue
            if name in TPM_VARS:
                continue
            if name == "PK" and not keep_pk:
                # Deleting the Platform Key is what actually turns Secure Boot off: with no PK
                # the firmware reports SetupMode=1 and SecureBoot=0, and
                # DxeImageVerificationHandler returns success for every image. Clearing the
                # Valid bit is exactly how the firmware itself deletes an NVAR entry, and a
                # 1 -> 0 bit change is what flash allows without an erase.
                for e in chain(img, o, end):
                    counts["PK.entries"] += 1
                    if img[e + 9] & 0x80:
                        counts["PK.valid"] += 1
                        put(e + 9, img[e + 9] & ~0x80)
                        counts["PK.invalidated"] += 1
                        log.append(f"PK entry {e:#x}: Valid bit cleared (platform -> Setup Mode)")
                    else:
                        log.append(f"PK entry {e:#x}: already invalid, nothing to do")
                continue
            if name not in ("AMITSESetup", "SecureBootSetup", "Setup"):
                continue
            for e in chain(img, o, end):
                es, en, ea, enm, ds, de = entry_layout(img, e)
                if ea & 0x10:
                    raise FixError(f"{name} entry at {e:#x} has an extended header; refusing to edit it")
                dlen = de - ds
                if name == "AMITSESetup" and dlen == 0x8D:
                    if img[ds:ds + 0x8C].strip(b"\0"):
                        if STOCK_ADMIN_HASH in img[ds:ds + 0x8C]:
                            counts["stock_hash_cleared"] += 1
                        for i in range(ds, ds + 0x8C):
                            put(i, 0)
                        log.append(f"cleared passwords in AMITSESetup entry {e:#x}")
                    if img[ds + FULL_SCREEN_LOGO]:
                        log.append(f"AMITSESetup entry {e:#x}: Full Screen Logo "
                                   f"{img[ds + FULL_SCREEN_LOGO]} -> 0")
                        put(ds + FULL_SCREEN_LOGO, 0, is_extra=True)
                        counts["FullScreenLogo"] += 1
                    counts["AMITSESetup"] += 1
                elif name == "SecureBootSetup" and dlen == 7:
                    log.append(f"SecureBootSetup entry {e:#x}: Attempt Secure Boot {img[ds]} -> 0")
                    put(ds, 0)
                    counts["SecureBootSetup"] += 1
                    # byte 2 is Factory Key Provision. SecureBootDXE re-enrols Dolby's PK/KEK/db
                    # from the firmware volume whenever this is 1 and the platform is in Setup
                    # Mode, which would undo the PK deletion on the very next boot.
                    if img[ds + 2] != 0:
                        log.append(f"SecureBootSetup entry {e:#x}: Factory Key Provision {img[ds + 2]} -> 0")
                        put(ds + 2, 0)
                        counts["FactoryKeyProvision"] += 1
                elif name == "Setup" and dlen == 0x104F and not keep_bios_lock:
                    if img[ds + 0x8E2] != 0:
                        log.append(f"Setup entry {e:#x}: BIOS Lock {img[ds + 0x8E2]} -> 0")
                    put(ds + 0x8E2, 0)
                    counts["Setup.BiosLock"] += 1
                elif dlen != RECORD_LENGTHS.get(name):
                    # Named right, a different size: the offsets this fix
                    # edits point at something else inside it, so nothing in
                    # it is touched. Not a verdict on its own - this unit has
                    # a six-byte `Setup` beside its two real ones - but it is
                    # the explanation when a whole kind is missing.
                    counts["other_length"] += 1
                    counts["%s.other_length" % name] = (
                        counts.get("%s.other_length" % name, 0) + 1)
                    log.append(
                        f"{name} entry {e:#x} is {dlen} bytes, not the "
                        f"{RECORD_LENGTHS[name]} this fix edits, so nothing in "
                        f"it was changed")

    stores = find_nvram_stores(img)
    if not stores:
        raise FixError("found no NVRAM store")
    if len(stores) > 2:
        raise FixError(f"found {len(stores)} NVRAM stores, expected 1 or 2")
    util.info(f"NVRAM stores: {len(stores)} " + " ".join(f"{vo:#x}" for vo, _, _ in stores))
    for vo, s, e in stores:
        handle(s, e, 0)
    if append:
        add_timeout(img, stores, counts, log, put, last)
    return stores, counts, log, touched, extra, last


def add_timeout(img, stores, counts, log, put, last):
    # Stock units have no live Timeout: the firmware serves the 1 s from
    # StdDefaults. A live entry is appended into the store's free space, which
    # is all 0xFF, so it is still bit-clearing only.
    store = live_store(img, stores)
    if store is None:
        log.append("setup prompt left alone: no single live NVRAM store to add it to")
        return
    vo, s, e = store
    head, live, default, end, table = find_timeout(img, store)
    if head is not None:
        log.append(f"setup prompt already set on this unit: {live} s, left alone")
        return
    if GLOBAL_GUID not in table:
        log.append("setup prompt left alone: the live store has no EFI global GUID")
        return
    entry = timeout_entry(table.index(GLOBAL_GUID), SETUP_PROMPT_SECONDS)
    _, gtop = guid_table(img, s, e)
    if gtop - end < len(entry) + FREE_RESERVE:
        log.append(f"setup prompt left alone: only {gtop - end:#x} bytes free in "
                   f"the live store")
        return
    here = img[end:end + len(entry)]
    if (any(c != 0xFF and c != w for c, w in zip(here, entry))
            or any(c != 0xFF for c in img[end + len(entry):gtop])):
        log.append(f"setup prompt left alone: the free space at {end:#x} is not empty")
        return
    # The signature goes on last, so a write cut short leaves no half entry
    # the firmware would take for a variable.
    for k in range(4, len(entry)):
        put(end + k, entry[k], is_extra=True)
    for k in range(4):
        put(end + k, entry[k], is_extra=True)
        last.append(end + k)
    counts["Timeout.added"] += 1
    log.append(f"Timeout entry at {end:#x} in store {vo:#x}: setup prompt "
               f"{'?' if default is None else default} -> {SETUP_PROMPT_SECONDS} s")


def tpm_var_ranges(img, stores):
    """Byte ranges of every TPM-related variable entry, for the do-not-touch assertion."""
    out = []
    for vo, s, e in stores:
        for o in walk(img, s, e):
            size, nxt, attr, name, ds, de = entry_layout(img, o)
            if name in TPM_VARS:
                for c in chain(img, o, e):
                    cs = u16(img, c + 4)
                    out.append((c, c + cs))
    return out


def u16le(s):
    return s.encode("utf-16le")


def module_patches():
    old = u16le('"Scotland-sudden-south-mayor"') + b"\0\0"
    new = u16le('"EMPTY_DATA"')
    new = new + b"\0" * (len(old) - len(new))
    sb_find = "0A82450A01000000000000000287020000000029020F0F331734176028"
    sb_repl = "0A82450A00000000000000000287020000000029020F0F331734176028"
    at_find = "05913517361762282F00000014100001005B06000000010907040000000009070300200001"
    at_repl = "05913517361762282F00000014100001005B06000000000907040020000009070300000001"
    bl_find = "05913E083F0849010100E208101000010009070400000000090703000000015B06000000015B0601000001"
    bl_repl = "05913E083F0849010100E208101000010009070400000000090703000000015B06000000005B0601000000"
    return [
        (AMITSE_GUID, old.hex().upper(), new.hex().upper(), "AMITSE: default admin password -> none"),
        (SETUP_GUID, sb_find, sb_repl, "Setup: show the Secure Boot page"),
        (SETUP_GUID, at_find, at_repl, "Setup: Attempt Secure Boot default Disabled"),
        (SETUP_GUID, bl_find, bl_repl, "Setup: BIOS Lock default Disabled"),
    ]


WINDOWS = sys.platform.startswith("win")


def tools_dir():
    """Where this platform's UEFITool binaries live.

    They are kept apart rather than in one folder because they are different
    builds of different things: Windows uses LongSoft's published pair, and
    Linux uses a UEFIExtract built from the A76 source plus a UEFIReplace built
    from `old_engine`, which is the only branch that still has it. Both come
    from the same 0.28.0 source as the Windows one, and both produce the same
    bytes - checked against a known-good image rather than assumed.
    """
    return blobs.path("uefitool" if WINDOWS else "uefitool-linux")


def _tool_name(name):
    return name + (".exe" if WINDOWS else "")


def tool_env():
    """The environment UEFITool's binaries run in.

    A Linux UEFIReplace linked against a shared Qt carries its libraries in a
    `lib/` folder beside it; they go on the loader's path for the few seconds it
    runs, and nowhere else. A static one has no such folder and this does
    nothing.
    """
    env = dict(os.environ)
    libs = os.path.join(tools_dir(), "lib")
    if not WINDOWS and os.path.isdir(libs):
        was = env.get("LD_LIBRARY_PATH")
        env["LD_LIBRARY_PATH"] = libs + ((os.pathsep + was) if was else "")
    return env


def full_mode_available(tools=None):
    """Can full mode run here? It needs UEFIExtract and UEFIReplace."""
    for name in ("UEFIExtract", "UEFIReplace"):
        if not os.path.exists(os.path.join(tools or tools_dir(), _tool_name(name))):
            return False
    return True


def _tool(tools, name):
    """UEFITool's binary for this platform, checked before it is used."""
    exe = _tool_name(name)
    p = os.path.join(tools or tools_dir(), exe)
    if not os.path.exists(p):
        raise FixError(
            "full mode needs %s and this build does not have it at %s. nvram mode needs "
            "nothing extra." % (exe, p))
    if not WINDOWS and not os.access(p, os.X_OK):
        try:
            os.chmod(p, 0o755)      # a bundle does not always keep the bit
        except OSError:
            pass
    return p


def extract_body(tools, image, guid, work, tag):
    outdir = os.path.join(work, tag)
    r = subprocess.run([_tool(tools, "UEFIExtract"), image, guid, "-o", outdir, "-m", "body", "-t", "10"],
                       capture_output=True, text=True, env=tool_env())
    p = os.path.join(outdir, "body.bin")
    if not os.path.exists(p):
        # say why, the way replace_body does: when this fails on somebody
        # else's unit, UEFIExtract's own complaint is the whole diagnosis
        why = " ".join(x.strip() for x in (r.stdout, r.stderr) if x and x.strip())
        raise FixError("could not extract the PE32 body of %s from %s%s"
                       % (guid, image, (": " + why[:300]) if why else ""))
    return open(p, "rb").read()


def replace_body(tools, image, guid, body_path, out):
    r = subprocess.run([_tool(tools, "UEFIReplace"), image, guid, "10", body_path, "-o", out],
                       capture_output=True, text=True, env=tool_env())
    if r.returncode != 0 or not os.path.exists(out):
        raise FixError(f"UEFIReplace failed for {guid}: {r.stdout} {r.stderr}")


def patch_modules(tools, stage_img, work):
    stage = os.path.join(work, "stage.bin")
    open(stage, "wb").write(stage_img)
    wanted = {}
    todo = 0
    for guid, find, repl, why in module_patches():
        if guid not in wanted:
            wanted[guid] = bytearray(extract_body(tools, stage, guid, work, "orig-" + guid[:8]))
        fb, rb = bytes.fromhex(find), bytes.fromhex(repl)
        n = wanted[guid].count(fb)
        if n == 0 and wanted[guid].count(rb) == 1:
            util.info(f"  {why}: already done on this unit")
            continue
        if n != 1:
            raise FixError(f"{why}: pattern found {n} times (expected 1); nothing written")
        i = wanted[guid].find(fb)
        wanted[guid][i:i + len(fb)] = rb
        util.info(f"  {why} (module offset {i:#x})")
        todo += 1
    if not todo:
        raise AlreadyFull("every module patch is already on this image")
    cur = stage
    for k, (guid, body) in enumerate(wanted.items()):
        bp = os.path.join(work, f"new-{guid[:8]}.pe")
        open(bp, "wb").write(body)
        nxt = os.path.join(work, f"step{k + 1}.bin")
        replace_body(tools, cur, guid, bp, nxt)
        cur = nxt
    out = bytearray(open(cur, "rb").read())
    if len(out) != len(stage_img):
        raise FixError("rebuilt image changed size; nothing written")
    for guid, body in wanted.items():
        got = extract_body(tools, cur, guid, work, "check-" + guid[:8])
        if got != bytes(body):
            raise FixError(f"verification failed: {guid} in the rebuilt image differs from the patched module")
    lo, hi = diff_span(out, stage_img)
    vol = dxe_volume_range(stage_img)
    if lo is None or not (vol[0] <= lo and hi < vol[1]):
        raise FixError(f"rebuilt image changed bytes outside the DXE volume ({lo}, {hi}); nothing written")
    util.info(f"  module changes confined to {lo:#x}-{hi:#x} (DXE volume {vol[0]:#x}-{vol[1]:#x})")
    return out


def dxe_volume_range(img):
    best = None
    for vo in range(0xA00000, 0x1000000, 0x10000):
        if img[vo + 0x28:vo + 0x2C] == b"_FVH":
            ln = struct.unpack_from("<Q", img, vo + 0x20)[0]
            if best is None or ln > best[1] - best[0]:
                best = (vo, vo + ln)
    return best


def compute_nvram_patch(data, keep_bios_lock=False, keep_pk=False, append=True):
    """Patch a dump's NVRAM in memory and return (image, patch, counts, log).

    `patch` is a list of (offset, old, new) in offset order, except that a new
    entry's signature comes last; every entry is a 1 -> 0 bit change inside a
    live NVRAM store, so applying it needs no flash erase.

    `append=False` leaves out the one new entry, the setup prompt, for a write
    through the firmware's own window: the firmware writes a variable of its
    own when that window is used (`Ep`), finds the new entry where its free
    space should start, and rebuilds the store from the copy it took at boot.
    Measured on K0008004: every byte of the fix gone ten seconds after it
    verified.
    Every self-check runs here, and any failure raises SystemExit before a
    caller can write anything.
    """
    img = bytearray(data)
    if len(img) != 16 * 1024 * 1024 or u16(img, 0x10) != 0xA55A or img[0x12:0x14] != b"\xf0\x0f":
        raise FixError("not a 16 MB Intel flash image")
    orig = bytes(img)

    stores = find_nvram_stores(img)
    tpm_ranges = tpm_var_ranges(img, stores)

    stores, counts, log, touched, extra, last = patch_nvram(img, keep_bios_lock, keep_pk,
                                                            append)

    # Only when NOTHING of any kind was found. 0.1.45 gave the caller a
    # careful path for a firmware that lays one kind of record out
    # differently - say what could not be reached, do not mark the unit,
    # print PART DONE - and this hard stop in front of it meant two of its
    # three cases could never get there: `stockcheck`, the command for
    # finding out what an unfamiliar unit is, died here before printing a
    # single line of it.
    if not (counts["SecureBootSetup"] or counts["AMITSESetup"]
            or counts["Setup.BiosLock"] or counts["PK.entries"]):
        raise FixError("no NVRAM record of any kind this fix knows; nothing written")
    if not keep_pk and counts["PK.invalidated"] < 1:
        # a unit that has been through this already has no valid Platform Key, so
        # it is in Setup Mode with Secure Boot off and there is nothing to clear
        if counts["PK.valid"]:
            raise FixError("a valid Platform Key is present but was not invalidated; nothing written")
        if counts["PK.entries"]:
            log.append("every Platform Key entry is already invalid: the platform is in Setup Mode")
        else:
            log.append("no Platform Key entry at all: the platform has nothing to enforce with")

    # every changed byte must be one we meant to change ...
    diff = {i for i in range(len(img)) if img[i] != orig[i]}
    if diff != touched:
        raise FixError(f"unexpected byte changes ({len(diff - touched)} extra); nothing written")
    # ... must live inside an NVRAM store ...
    for i in sorted(diff):
        if not any(s <= i < e for _, s, e in stores):
            raise FixError(f"NVRAM patch touched {i:#x} outside the NVRAM stores; nothing written")
    # ... must not land inside any TPM variable ...
    for i in sorted(diff):
        for lo, hi in tpm_ranges:
            if lo <= i < hi:
                raise FixError(f"patch touched TPM variable bytes at {i:#x}; nothing written")
    # ... and must only clear bits, so the patch can be programmed without an erase.
    for i in sorted(diff):
        if img[i] & ~orig[i]:
            raise FixError(f"patch sets bits at {i:#x} ({orig[i]:#04x} -> {img[i]:#04x}); nothing written")

    log.append(f"TPM variables untouched ({len(tpm_ranges)} entries checked: {', '.join(TPM_VARS)})")
    log.append(f"NVRAM bytes changed: {len(diff)}")
    counts["extra_bytes"] = len(diff & extra)
    tail = [i for i in last if i in diff]
    patch = sorted((i, orig[i], img[i]) for i in diff if i not in tail)
    patch += [(i, orig[i], img[i]) for i in tail]
    return img, patch, counts, log


def compute_full_patch(data, keep_bios_lock=False, keep_pk=False, tools=None,
                       workdir=None):
    """The full-mode image: the NVRAM patch plus the two DXE module patches.

    Returns (image, nvram_patch, counts, log, dxe_range). The DXE range is where
    the rebuilt modules landed, which is what has to be erased and written -
    everything outside it is identical to the image that went in, and that is
    checked rather than assumed.

    Because the DXE volume is LZMA compressed, a few bytes changed inside a
    module re-emit the whole compressed section: measured 2.17 MB over 8648 runs
    on this firmware. So this is not a byte patch like the NVRAM one, and
    writing it needs an erase.
    """
    img, patch, counts, lines = compute_nvram_patch(data, keep_bios_lock, keep_pk)
    work = workdir or tempfile.mkdtemp(prefix="liberace-full-")
    made_work = workdir is None
    try:
        full = patch_modules(tools, bytes(img), work)
    finally:
        if made_work:
            shutil.rmtree(work, ignore_errors=True)
    before = bytes(img)
    lo, hi = diff_span(full, before)
    if lo is None:
        raise FixError("full mode changed nothing, which cannot be right")
    vol = dxe_volume_range(before)
    if not (vol[0] <= lo and hi < vol[1]):
        raise FixError("full mode changed bytes outside the DXE volume; nothing written")
    return bytes(full), patch, counts, lines, (lo, hi)


def main():
    ap = argparse.ArgumentParser(description="Fix a Dolby Voice Hub (CID1007) BIOS dump: no default password, Secure Boot off, BIOS Lock off. Never touches the TPM.")
    ap.add_argument("dump")
    ap.add_argument("out")
    ap.add_argument("--mode", choices=["nvram", "full"], default="nvram")
    ap.add_argument("--tools", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "tools"))
    ap.add_argument("--keep-bios-lock", action="store_true")
    ap.add_argument("--keep-pk", action="store_true",
                    help="leave the Platform Key enrolled (Secure Boot will stay ON)")
    ap.add_argument("--emit-patch", metavar="FILE",
                    help="also write the NVRAM byte patch as 'offset old new' lines")
    a = ap.parse_args()

    img, patch, counts, log = compute_nvram_patch(
        open(a.dump, "rb").read(), a.keep_bios_lock, a.keep_pk)
    for l in log:
        util.info("  " + l)
    util.info("NVRAM: %s" % (counts,))

    if a.emit_patch:
        with open(a.emit_patch, "w", newline="\n") as f:
            for off, old, new in patch:
                f.write("%#09x %#04x %#04x\n" % (off, old, new))
        util.info(f"wrote {a.emit_patch} ({len(patch)} byte changes)")

    if a.mode == "full":
        work = tempfile.mkdtemp(prefix="dolbyfix-", dir=os.path.dirname(os.path.abspath(a.out)))
        try:
            img = patch_modules(a.tools, bytes(img), work)
        finally:
            shutil.rmtree(work, ignore_errors=True)
    open(a.out, "wb").write(img)
    util.info(f"wrote {a.out} ({a.mode}) sha256 {hashlib.sha256(img).hexdigest()}")


if __name__ == "__main__":
    main()
