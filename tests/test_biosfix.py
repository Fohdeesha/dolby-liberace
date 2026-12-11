"""Offline gates for the patcher. No hardware, no network.

Run from the project root:  python -I tests/test_biosfix.py

The images live outside the project (they are large and private), so the path
is taken from DOLBY_IMAGES or defaults to the folder above it.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from liberace.engine import biosfix, log  # noqa: E402

IMAGES = os.environ.get("DOLBY_IMAGES") or os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))

FAILED = []


def check(name, got, want, show=None):
    ok = got == want
    shown = show if show is not None else got
    print("    %-32s %-14s %s" % (name, shown, "ok" if ok else "WANTED %s" % (want,)))
    if not ok:
        FAILED.append("%s: got %r, wanted %r" % (name, got, want))


def load(name):
    p = os.path.join(IMAGES, name)
    if not os.path.exists(p):
        print("  SKIP, no %s" % p)
        return None
    with open(p, "rb") as f:
        return f.read()


def patch_counts(data):
    img, patch, counts, _ = biosfix.compute_nvram_patch(data)
    return img, patch, counts


def stock_image(name):
    """A unit as Dolby shipped it: lock on, Secure Boot on, stock password.

    The counts are not fixed numbers - they scale with how many live NVRAM
    stores the firmware has written, which is 1 or 2 depending on the unit's
    history. Tying them to the store count is what would catch a build where
    one store was missed.
    """
    print("\n%s" % name)
    data = load(name)
    if data is None:
        return
    nstores = len(biosfix.find_nvram_stores(bytearray(data)))
    img, patch, counts = patch_counts(data)

    check("live NVRAM stores", nstores in (1, 2), True, show=nstores)
    check("Attempt Secure Boot, one a store", counts["SecureBootSetup"], nstores)
    check("Factory Key Provision, one a store", counts["FactoryKeyProvision"], nstores)
    check("PK invalidated, one a store", counts["PK.invalidated"], nstores)
    check("stock admin hash, one a store", counts["stock_hash_cleared"], nstores)
    check("AMITSESetup entries, at least one", counts["AMITSESetup"] >= nstores, True,
          show=counts["AMITSESetup"])
    # BIOS Lock is in every Setup record and in StdDefaults, so it is many per
    # store; the invariant is that it scales and is never zero
    check("BIOS Lock entries, several a store",
          counts["Setup.BiosLock"] >= 8 * nstores, True, show=counts["Setup.BiosLock"])

    # the whole point: every change clears bits, so no erase is ever needed
    bad = [(o, old, new) for o, old, new in patch if new & ~old]
    check("every change clears bits", bad, [])

    # and the patched image differs from the dump at exactly those offsets
    offs = {o for o, _, _ in patch}
    actual = {i for i in range(len(data)) if img[i] != data[i]}
    check("changed only where the patch says", actual, offs,
          show="%d bytes" % len(actual))

    # applying it twice is a no-op, so a half-applied write can be re-run
    _, patch2, _ = patch_counts(bytes(img))
    check("re-running finds nothing to do", patch2, [])

    # a patched image must still report Secure Boot off and the lock off
    check("patch is inside the NVRAM stores",
          all(any(s <= o < e for _, s, e in biosfix.find_nvram_stores(bytearray(data)))
              for o, _, _ in patch), True)

    check("Full Screen Logo, every AMITSESetup record",
          counts.get("FullScreenLogo"), counts["AMITSESetup"])
    check("a setup prompt entry is added", counts.get("Timeout.added"), 1)
    check("and the signature goes on last",
          bytes(new for _, _, new in patch[-4:]), b"NVAR")
    store = biosfix.live_store(img, biosfix.find_nvram_stores(img))
    head, live, default, _, _ = biosfix.find_timeout(img, store)
    check("stock prompt comes from the defaults", default, 1)
    check("patched prompt is live", (head is not None, live),
          (True, biosfix.SETUP_PROMPT_SECONDS))

    # Through the firmware's own write window only bits in place are cleared:
    # the firmware writes `Ep` of its own there and rebuilds the store from
    # its boot copy around a new entry (K0008004, 2026-12-11).
    first, inplace, c2, _ = biosfix.compute_nvram_patch(data, append=False)
    check("a write through the window adds no entry", c2.get("Timeout.added"), 0)
    sig = patch[-4][0]
    check("and is the same edits less the entry",
          (set(inplace) <= set(patch), sorted(set(patch) - set(inplace))),
          (True, sorted(p for p in patch if sig <= p[0] < sig + 0x15)))
    check("the logo still goes with it", c2["extra_bytes"], c2["FullScreenLogo"])
    _, rest, c3, _ = biosfix.compute_nvram_patch(bytes(first))
    check("and the entry is all that is left after it",
          (c3.get("Timeout.added"), len(rest), c3["extra_bytes"]),
          (1, len(patch) - len(inplace), len(rest)))


DXE = (0xA50000, 0xDD0000)


def full_mode(dump, reference, nvram_may_differ=0):
    """Full mode must reproduce the reference image's DXE volume exactly.

    This is the gate that makes the DXE path trustworthy without hardware. The
    volume is LZMA compressed, so a few bytes changed inside a module re-emit
    the whole compressed section - about 2.17 MB - and the only way to know that
    rebuild is right is for it to equal a volume that was built by hand and is
    known good.

    `nvram_may_differ` is how many NVRAM bytes the reference is allowed to be
    behind by. `REFERENCE-ONLY_dolby_1_fullfix.bin` was built on 2026-11-28,
    before the patcher learnt to clear Factory Key Provision and invalidate the
    Platform Key, so it is two bytes per store short of what is built now. The
    DXE volume still has to match exactly.

    Both references also predate the setup prompt and Full Screen Logo, so
    those bytes are allowed on top.

    Needs UEFIExtract and UEFIReplace, so it skips where they are not bundled.
    """
    print("\nfull mode: %s -> %s" % (dump, reference))
    a, b = load(dump), load(reference)
    if a is None or b is None:
        return
    nvram_may_differ += patch_counts(a)[2]["extra_bytes"]
    try:
        built, _, _, _, rng = biosfix.compute_full_patch(a)
    except biosfix.FixError as e:
        if "full mode needs" in str(e):
            print("  SKIP, %s" % str(e)[:60])
            return
        raise
    check("DXE volume equals the reference",
          built[DXE[0]:DXE[1]] == b[DXE[0]:DXE[1]], True)
    check("changes inside the DXE volume",
          DXE[0] <= rng[0] and rng[1] < DXE[1], True, show="%#x-%#x" % rng)
    outside = [i for i in range(len(built))
               if built[i] != b[i] and not (DXE[0] <= i < DXE[1])]
    check("bytes differing outside the DXE volume", len(outside), nvram_may_differ,
          show="%d" % len(outside))
    if outside:
        check("and they are all in the NVRAM stores",
              all(0xA00000 <= i < 0xA40000 for i in outside), True)


def verdicts():
    """stockcheck must tell the three states apart, and for the right reasons.

    The patcher's counts are not all what their names suggest - two of them count
    records found rather than settings that are on - so the verdict is read from
    the settings themselves. `jon_bioslockon.bin` is the case that matters: BIOS
    Lock was put back for testing while Secure Boot stayed off, so it is neither
    stock nor fixed, and anything that called it either would be wrong.
    """
    from liberace.engine import restore

    print("\nstockcheck verdicts")
    cases = (
        ("dolby_jon.bin", "stock", dict(bios_lock_on=2, attempt_secure_boot_on=1,
                                        factory_key_provision_on=1, pk_valid=1,
                                        stock_admin_hash=1)),
        ("jon_nvfix.bin", "fixed", dict(bios_lock_on=0, attempt_secure_boot_on=0,
                                        factory_key_provision_on=0, pk_valid=0,
                                        stock_admin_hash=0)),
        ("jon_bioslockon.bin", "part way", dict(bios_lock_on=2,
                                                attempt_secure_boot_on=0,
                                                factory_key_provision_on=0,
                                                pk_valid=0, stock_admin_hash=0)),
    )
    for name, want, fields in cases:
        data = load(name)
        if data is None:
            continue
        f = restore.stock_facts(data)
        got = "stock" if f["stock"] else ("fixed" if f["fixed"] else "part way")
        check("%s is %s" % (name, want), got, want)
        for k, v in sorted(fields.items()):
            check("  %s %s" % (name, k), f[k], v)
        if want == "fixed":
            check("  %s only the setup prompt and logo left" % name,
                  f["bytes_the_fix_would_change"], f["setup_bytes_left"])
            check("  %s setup prompt" % name, f["setup_prompt"], 1)
            done = restore.stock_facts(bytes(biosfix.compute_nvram_patch(data)[0]))
            check("  %s once patched, nothing left" % name,
                  (done["fixed"], done["bytes_the_fix_would_change"],
                   done["full_screen_logo_on"], done["setup_prompt"]),
                  (True, 0, 0, biosfix.SETUP_PROMPT_SECONDS))
        else:
            check("  %s has something to change" % name,
                  f["bytes_the_fix_would_change"] > 0, True,
                  show=f["bytes_the_fix_would_change"])


def setup_prompt(name):
    """The new Timeout entry: picked back up when cut short, never forced."""
    print("\nsetup prompt on %s" % name)
    data = load(name)
    if data is None:
        return
    img, patch, counts = patch_counts(data)
    sig = [o for o, _, _ in patch[-4:]]

    cut = bytearray(img)
    for o in sig:
        cut[o] = data[o]
    _, again, c = patch_counts(bytes(cut))
    check("a write cut before the signature",
          [(o, n) for o, _, n in again], [(o, img[o]) for o in sig])
    check("is finished, not added twice", c["Timeout.added"], 1)

    dirty = bytearray(data)
    dirty[sig[0] + 0x40] = 0x00
    d_img, d_patch, d_counts = patch_counts(bytes(dirty))
    check("free space that is not empty is left alone",
          d_counts["Timeout.added"], 0)
    check("and nothing is written into it",
          [o for o, _, _ in d_patch if sig[0] <= o < sig[0] + 0x100], [])

    mine = bytearray(img)
    mine[sig[0] + 19] = 10
    _, kept, k = patch_counts(bytes(mine))
    check("a prompt the owner set is kept", (kept, k["Timeout.added"]), ([], 0))
    store = biosfix.live_store(mine, biosfix.find_nvram_stores(mine))
    check("and read back as theirs", biosfix.find_timeout(mine, store)[1], 10)


def refuses_rubbish():
    print("\nrefusing images it does not understand")
    for name, blob in (("too short", b"\xff" * 1024),
                       ("right size, no descriptor", b"\xff" * (16 * 1024 * 1024))):
        try:
            biosfix.compute_nvram_patch(blob)
        except biosfix.FixError as e:
            print("    %-28s refused: %s" % (name, str(e)[:48]))
        else:
            FAILED.append("%s was accepted" % name)


def main():
    log.VERBOSE = False
    print("images from %s" % IMAGES)

    stock_image("dolby_1.bin")
    stock_image("dolby_jon.bin")

    # Jon's unit as it sits now: BIOS Lock was put back on for testing, but
    # Secure Boot and the password stay off, so only the lock is left to clear
    print("\njon_bioslockon.bin (relocked for testing)")
    data = load("jon_bioslockon.bin")
    if data is not None:
        img, patch, counts = patch_counts(data)
        check("BIOS Lock entries cleared", counts["Setup.BiosLock"] >= 1, True)
        check("every change clears bits",
              [(o, a, b) for o, a, b in patch if b & ~a], [])

    full_mode("dolby_jon.bin", "jon_fullfix.bin")
    full_mode("dolby_1.bin", "fix/REFERENCE-ONLY_dolby_1_fullfix.bin", nvram_may_differ=4)

    setup_prompt("dolby_1.bin")
    setup_prompt("dolby_jon.bin")

    verdicts()

    refuses_rubbish()

    # Pressing the button twice must not erase the DXE volume twice. An image
    # that already has the rebuilt modules has none of the stock byte patterns
    # left to find, which used to come back as "pattern found 0 times" and a
    # failed run.
    print("\nfull mode, run twice")
    if biosfix.full_mode_available():
        stock = load("dolby_jon.bin")
        done = load("jon_fullfix.bin")
        if stock is not None:
            try:
                biosfix.compute_full_patch(stock)
                check("a stock image builds a new one", True, True)
            except biosfix.FixError as e:
                check("a stock image builds a new one", "refused: %s" % e, True)
        if done is not None:
            try:
                biosfix.compute_full_patch(done)
                check("an already-rebuilt image is recognised", "it built again", True)
            except biosfix.AlreadyFull:
                check("an already-rebuilt image is recognised", True, True)
            except biosfix.FixError as e:
                check("an already-rebuilt image is recognised",
                      "wrong error: %s" % e, True)
        check("and that is a kind of FixError, so old callers still catch it",
              issubclass(biosfix.AlreadyFull, biosfix.FixError), True)
    else:
        print("  UEFITool is not in this build; skipped")

    print("")
    if FAILED:
        print("%d FAILED:" % len(FAILED))
        for f in FAILED:
            print("  - %s" % f)
        return 1
    print("all gates passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
