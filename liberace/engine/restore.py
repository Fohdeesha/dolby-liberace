"""Put a unit back to a reference image, and say honestly how stock it is.

This exists so the unlock can be tested from a genuinely stock unit over and
over. It is also the undo button: every run keeps the unit's own untouched
flash, and this is what writes it back.

What the hardware allows, measured on this board:

    descriptor  0x000000-0x000fff   writable from the OS
    GbE         0x001000-0x002fff   writable
    ME          0x003000-0x9fffff   writable
    BIOS        0xa00000-0xffffff   writable once BIOS Lock is off, or through
                                    the InSMM.STS window while it is on

So the whole chip *could* be written, but only the BIOS region is written here,
and that is a deliberate choice rather than a limitation:

  * everything this tool ever changes lives in the BIOS region - the NVRAM
    stores and, in full mode, the DXE volume;
  * the ME rewrites its own NVM continuously. Measured against a dump taken
    before any of this work: 16 blocks differ after a single boot and 99 blocks
    (237 KB) after a month. Writing an old ME state back cannot make it stay
    stock, it drifts again on the next boot, and a failed ME write is the one
    failure that leaves a board that does not boot at all;
  * the descriptor and GbE have been byte-identical to the reference throughout,
    so there is nothing to put back.

"Stock" is therefore reported as a byte list, never claimed as an image hash -
the firmware rewrites parts of NVRAM on every boot, so two stock units, or one
unit twice, never hash the same.
"""
import os

from . import biosfix, stage, util

REGIONS = (
    ("descriptor", 0x000000, 0x001000),
    ("GbE", 0x001000, 0x003000),
    ("ME", 0x003000, 0xA00000),
    ("BIOS", 0xA00000, 0x1000000),
)
BIOS_REGION = (0xA00000, 0x1000000)
BLOCK = 0x1000


def block_diff(a, b, lo, hi):
    """[(offset, bytes differing)] for each 4 KB block that differs."""
    out = []
    for o in range(lo, hi, BLOCK):
        if a[o:o + BLOCK] != b[o:o + BLOCK]:
            n = sum(1 for i in range(o, min(o + BLOCK, len(a))) if a[i] != b[i])
            out.append((o, n))
    return out


def report_diff(live, reference):
    """Compare a live read with the reference and print it region by region."""
    summary = {}
    for name, lo, hi in REGIONS:
        blocks = block_diff(live, reference, lo, hi)
        summary[name] = (len(blocks), sum(n for _, n in blocks))
        if not blocks:
            util.ok("%-11s %#09x-%#09x  identical to the reference" % (name, lo, hi - 1))
        else:
            util.info("%-11s %#09x-%#09x  %d blocks, %d bytes differ"
                      % (name, lo, hi - 1, len(blocks), sum(n for _, n in blocks)))
    return summary


# The byte in an NVRAM store's header that says whether the firmware is using
# it. 0xf0 live, 0xe0 retired.
STORE_LIVE = biosfix.STORE_LIVE
STORE_FLAG = biosfix.STORE_FLAG

BIOS_LOCK = 0x8E2
SETUP_LEN = 0x104F
AMITSE_LEN = 0x8D
SECUREBOOT_LEN = 7


def read_settings(image):
    """The settings that decide whether a unit is stock, read where they live.

    Walked the same way the patcher walks them, including the nested
    `StdDefaults` container, so the defaults count as well as the live records -
    a unit with BIOS Lock cleared live but still set in its defaults is not
    fixed, because "Restore Defaults" would bring it back.
    """
    img = bytearray(image)
    out = {"setup_records": 0, "bios_lock_on": 0,
           "securebootsetup_records": 0, "attempt_secure_boot_on": 0,
           "factory_key_provision_on": 0,
           "amitse_records": 0, "password_set": 0, "stock_admin_hash": 0,
           "full_screen_logo_on": 0,
           "pk_entries": 0, "pk_valid": 0,
           # records named right and laid out differently: another firmware
           # build, whose offsets this tool does not know
           "other_length": {}}
    stores = biosfix.find_nvram_stores(img)

    def walk_range(lo, hi):
        for o in biosfix.walk(img, lo, hi):
            size, nxt, attr, name, ds, de = biosfix.entry_layout(img, o)
            if name == "StdDefaults" and not attr & 0x10:
                walk_range(ds, de)
                continue
            if name == "PK":
                for e in biosfix.chain(img, o, hi):
                    out["pk_entries"] += 1
                    if img[e + 9] & 0x80:
                        out["pk_valid"] += 1
                continue
            if name not in ("Setup", "SecureBootSetup", "AMITSESetup"):
                continue
            for e in biosfix.chain(img, o, hi):
                es, en, ea, enm, eds, ede = biosfix.entry_layout(img, e)
                if ea & 0x10:
                    continue
                dlen = ede - eds
                if enm == "Setup" and dlen == SETUP_LEN:
                    out["setup_records"] += 1
                    if img[eds + BIOS_LOCK]:
                        out["bios_lock_on"] += 1
                elif enm == "SecureBootSetup" and dlen == SECUREBOOT_LEN:
                    out["securebootsetup_records"] += 1
                    if img[eds]:
                        out["attempt_secure_boot_on"] += 1
                    if img[eds + 2]:
                        out["factory_key_provision_on"] += 1
                elif enm == "AMITSESetup" and dlen == AMITSE_LEN:
                    out["amitse_records"] += 1
                    body = bytes(img[eds:eds + 0x8C])
                    if body.strip(b"\0"):
                        out["password_set"] += 1
                        if biosfix.STOCK_ADMIN_HASH in body:
                            out["stock_admin_hash"] += 1
                    if img[eds + biosfix.FULL_SCREEN_LOGO]:
                        out["full_screen_logo_on"] += 1
                elif enm and dlen != biosfix.RECORD_LENGTHS.get(enm):
                    # Only entries that name themselves: every chain's later
                    # links carry no name of their own and inherit the head's.
                    out["other_length"].setdefault(enm, set()).add(dlen)

    for vo, lo, hi in stores:
        walk_range(lo, hi)
    out["stores"] = len(stores)
    # Which of the two the firmware is actually using. The byte at +0x8f in
    # the store's own header is 0xf0 on the live one and 0xe0 on the retired
    # one - read off five images of this board, and seen to swap when the
    # firmware collects garbage. "live NVRAM stores 2" was never true: one of
    # the two is always retired, and a verdict that counts records in both
    # counts the retired one's.
    out["store_flags"] = [(vo, img[vo + 0x8F]) for vo, _, _ in stores]
    live = [vo for vo, flag in out["store_flags"] if flag == STORE_LIVE]
    out["live_store"] = live[0] if len(live) == 1 else None
    store = biosfix.live_store(img, stores)
    out["setup_prompt"] = out["setup_prompt_set"] = None
    if store is not None:
        head, seconds, default, _, _ = biosfix.find_timeout(img, store)
        out["setup_prompt_set"] = head is not None
        out["setup_prompt"] = seconds if head is not None else default
    return out


def stock_facts(image):
    """What state this unit is in, and how sure we are.

    `fixed` is the unambiguous one: the patcher finds nothing left to change.
    `stock` is every one of the four things the fix turns off still being on.
    Anything else is part way, which is reported as such rather than guessed at.
    """
    facts = read_settings(image)
    _, patch, counts, _ = biosfix.compute_nvram_patch(image)
    facts["bytes_the_fix_would_change"] = len(patch)
    facts["setup_bytes_left"] = counts.get("extra_bytes", 0)
    # An empty patch means "nothing left to change" only where the fix found
    # the records it edits. On a firmware that lays them out differently it
    # finds none of them, the patch comes back empty, and a unit nothing was
    # done to reads as already fixed - which is the one wrong answer this
    # whole function exists to avoid.
    facts["other_length"] = dict(
        (k, sorted(v)) for k, v in (facts.get("other_length") or {}).items())
    facts["records_found"] = bool(facts["setup_records"]
                                  and facts["securebootsetup_records"]
                                  and facts["amitse_records"])
    facts["fixed"] = (len(patch) == facts["setup_bytes_left"]
                      and facts["records_found"])
    # "On in at least one record, in either store" called a half-unlocked unit
    # stock: measured on K0008009 by a second audit pass, which read "BIOS Lock
    # on in 2" of 5 Setup records and printed "this unit is stock" twenty-two
    # seconds after BIOS_CNTL had said the lock was off. The settings that must
    # be on are on in EVERY record of their kind when a unit really is stock -
    # checked against three stock images of this board. The admin hash is the
    # exception and always was: a stock unit carries it in one AMITSESetup
    # record of the several it has.
    everywhere = (
        facts["setup_records"]
        and facts["bios_lock_on"] == facts["setup_records"]
        and facts["securebootsetup_records"]
        and facts["attempt_secure_boot_on"] == facts["securebootsetup_records"]
        and facts["factory_key_provision_on"] == facts["securebootsetup_records"]
        and facts["pk_entries"]
        and facts["pk_valid"] == facts["pk_entries"])
    facts["stock"] = bool(everywhere and facts["stock_admin_hash"])
    # And what it is when it is neither: some of each, which is what a unit
    # looks like when something has put an older copy of NVRAM back over a
    # store, or when a run stopped half way.
    facts["part_way"] = not facts["stock"] and not facts["fixed"]
    return facts


def print_stock_facts(f, bios_cntl=None, later=False):
    flags = f.get("store_flags") or []
    util.info("NVRAM stores                 %d%s"
              % (f["stores"],
                 "" if not flags else
                 "   (%s)" % ", ".join(
                     "%#x %s" % (vo, "live" if flag == STORE_LIVE else
                                 "retired" if flag == 0xE0 else
                                 "flag %#04x" % flag)
                     for vo, flag in flags)))
    util.info("Setup records                %d, BIOS Lock on in %d"
              % (f["setup_records"], f["bios_lock_on"]))
    util.info("SecureBootSetup records      %d, Attempt Secure Boot on in %d, "
              "Factory Key Provision on in %d"
              % (f["securebootsetup_records"], f["attempt_secure_boot_on"],
                 f["factory_key_provision_on"]))
    util.info("AMITSESetup records          %d, a password set in %d, the stock hash in %d"
              % (f["amitse_records"], f["password_set"], f["stock_admin_hash"]))
    util.info("Platform Key entries         %d, still valid %d"
              % (f["pk_entries"], f["pk_valid"]))
    util.info("Full Screen Logo             on in %d of %d AMITSESetup records"
              % (f.get("full_screen_logo_on", 0), f["amitse_records"]))
    if f.get("setup_prompt") is not None:
        util.info("Setup Prompt Timeout         %d s%s"
                  % (f["setup_prompt"],
                     "" if f.get("setup_prompt_set") else ", the firmware default"))
    util.info("bytes the fix would change   %d" % f["bytes_the_fix_would_change"])
    if not f.get("records_found", True):
        for name, count in (("Setup", f["setup_records"]),
                            ("SecureBootSetup", f["securebootsetup_records"]),
                            ("AMITSESetup", f["amitse_records"])):
            if count:
                continue
            other = (f.get("other_length") or {}).get(name)
            util.fail("no %s record of the %d bytes this fix edits%s - so "
                      "nothing inside it was read, and this unit is NOT fixed "
                      "whatever the byte count above says"
                      % (name, biosfix.RECORD_LENGTHS[name],
                         "" if not other else
                         ", only %s bytes"
                         % " and ".join(str(n) for n in other)))
    # The register is the one thing here that cannot be read two ways, and
    # until now nothing compared the two. A unit whose image says BIOS Lock is
    # on while BIOS_CNTL says it is off has had something put an older copy of
    # NVRAM back, or is half way through a run.
    if bios_cntl is not None:
        ble = (bios_cntl >> 1) & 1
        says_on = f["bios_lock_on"] and f["bios_lock_on"] == f["setup_records"]
        if says_on and not ble:
            util.warn("the settings say BIOS Lock is on and BIOS_CNTL %#04x says "
                      "it is off. The register is right about the hardware; the "
                      "settings are what the next boot would use." % bios_cntl)
        elif ble and not f["bios_lock_on"]:
            util.info("BIOS Lock is off in the settings and still latched in "
                      "hardware (BIOS_CNTL %#04x) - that is what a restart "
                      "clears" % bios_cntl)
    if f["stock"]:
        util.ok("this unit is stock: Secure Boot on, stock password, BIOS Lock on")
    elif f["fixed"] and f.get("setup_bytes_left"):
        util.ok("this unit is fixed: no password, Secure Boot off, BIOS Lock off")
        util.info("the %d s setup prompt and Full Screen Logo off are not all on "
                  "it yet; %s"
                  % (biosfix.SETUP_PROMPT_SECONDS,
                     "this run adds them after the restart" if later
                     else "running unlock again adds them"))
    elif f["fixed"]:
        util.ok("this unit is fixed: no password, Secure Boot off, BIOS Lock off, and "
                "nothing left for the fix to change")
    else:
        util.warn("this unit is part way: neither stock nor fully fixed")
        for name, on, total in (("BIOS Lock", f["bios_lock_on"], f["setup_records"]),
                                ("Attempt Secure Boot", f["attempt_secure_boot_on"],
                                 f["securebootsetup_records"]),
                                ("Factory Key Provision", f["factory_key_provision_on"],
                                 f["securebootsetup_records"]),
                                ("a valid Platform Key", f["pk_valid"],
                                 f["pk_entries"])):
            if on and total and on != total:
                util.warn("  %s is on in %d of %d records, so some of this "
                          "unit's settings are stock and some are not"
                          % (name, on, total))


def write_reference(ctl, reference, label="restore"):
    """Erase and write the BIOS region back to the reference image.

    This is the one write that is not erase-free, because putting bits back
    means setting them. flashrom does the erase, the write and the verify, and
    `--ifd -i bios -N` keeps it inside the BIOS region so the ME's own area is
    never touched.
    """
    out = stage.write_image(ctl, reference, label=label, ifd_bios_only=True)
    ok = "VERIFIED" in out.upper() or "rc=0" in out
    for line in out.strip().splitlines()[-14:]:
        util.info(line)
    return ok, out


def load_reference(path):
    if not os.path.exists(path):
        util.die("no reference image at %s" % path)
    with open(path, "rb") as f:
        blob = f.read()
    if len(blob) != 0x1000000:
        util.die("%s is %d bytes, not a 16 MB image" % (path, len(blob)))
    return blob
