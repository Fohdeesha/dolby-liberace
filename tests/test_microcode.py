"""The microcode update, checked offline against the real images.

This writes to the part of the flash the CPU reads at reset, so it is gated
harder than anything else here. What has to hold:

  * the FIT is found and parsed, and its microcode entries point at updates
    whose checksums are valid;
  * a replacement goes into **erased** space, so the write needs no erase and a
    half-finished one leaves a blob that fails its checksum - which the
    processor skips, booting on its own ROM microcode;
  * exactly two ranges change: the new blob, and the 8 bytes of FIT entry;
  * an older revision, a different CPU, or a platform-flag mismatch is refused
    rather than written;
  * the rebuilt image describes itself correctly afterwards.

usage: python -I tests/test_microcode.py
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from liberace.engine import log, microcode as mc  # noqa: E402

IMAGES = os.environ.get("DOLBY_IMAGES") or os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
# the build's own copy by default, so this gate runs wherever the source is
BLOB = os.environ.get("DOLBY_UCODE") or os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "liberace", "blobs", "ucode-06-4e-03.bin")

FAILED = []


def check(name, got, want, show=None):
    ok = got == want
    print("  %-52s %-18s %s" % (name, str(show if show is not None else got)[:18],
                                "ok" if ok else "WANTED %s" % (want,)))
    if not ok:
        FAILED.append(name)


def refuses(name, fn):
    try:
        fn()
    except mc.MicrocodeError as e:
        print("  %-52s refused: %s" % (name, str(e)[:40]))
        return
    FAILED.append("%s was not refused" % name)
    print("  %-52s NOT REFUSED" % name)


def load(name):
    p = os.path.join(IMAGES, name)
    if not os.path.exists(p):
        return None
    with open(p, "rb") as f:
        return f.read()


def main():
    log.VERBOSE = False
    img = load("dolby_jon.bin")
    if img is None:
        print("no dolby_jon.bin to test against; skipping")
        return 0

    print("reading what the BIOS carries")
    present = mc.describe(img)
    check("two microcode entries in the FIT", len(present), 2)
    sigs = sorted(p["update"]["sig"] for p in present if p["update"])
    check("both point at valid updates", len(sigs), 2)
    check("one of them is this CPU (0x406e3)", 0x406E3 in sigs, True)
    this = [p for p in present if p["update"] and p["update"]["sig"] == 0x406E3][0]
    check("its revision is the 2017 one", this["update"]["rev"], 0xC2)
    check("and it sits where the FIT says", this["offset"], 0xDD0400)
    check("the FIT entries carry size 0, so size comes from the blob",
          [p["entry"]["size"] for p in present], [0, 0])
    check("and their checksum byte is not in use (C_V clear)",
          [p["entry"]["cv"] for p in present], [False, False])

    print("\nthe offered update")
    if not os.path.exists(BLOB):
        print("  no blob at %s; the rest needs one" % BLOB)
        return 1 if FAILED else 0
    blob, info = mc.read_blob(BLOB)
    check("one update in the file", info["offset"], 0)
    check("for this CPU", info["sig"], 0x406E3)
    check("newer than the BIOS", info["rev"] > this["update"]["rev"], True,
          show="%#06x > %#06x" % (info["rev"], this["update"]["rev"]))
    check("platform flags overlap", bool(info["pf"] & this["update"]["pf"]), True)

    print("\nthe plan")
    new, p = mc.apply(img, blob, info)
    check("the blob lands block-aligned", p["blob_at"] % mc.BLOCK, 0)
    check("inside the microcode volume",
          mc.UCODE_FV[0] <= p["blob_at"] < mc.UCODE_FV[1], True,
          show="%#09x" % p["blob_at"])
    check("where the flash was erased",
          all(img[i] == 0xFF for i in range(p["blob_at"], p["blob_at"] + len(blob))),
          True)
    check("so only the FIT block needs erasing", p["erase_blocks"],
          [p["entry_at"] // mc.BLOCK * mc.BLOCK])
    check("it does not disturb the DXE volume", p["blob_at"] >= 0xDD0000, True)

    print("\nwhat changed")
    changed = [i for i in range(len(img)) if new[i] != img[i]]
    allowed = set()
    for start, length in p["writes"]:
        allowed.update(range(start, start + length))
    check("every changed byte was planned", set(changed) <= allowed, True,
          show="%d bytes" % len(changed))
    check("the old blob is still where it was",
          new[0xDD0400 + 0x100:0xDD0400 + 0x200] == img[0xDD0400 + 0x100:0xDD0400 + 0x200],
          True)

    print("\nand the result describes itself")
    after = mc.describe(new)
    mine = [a for a in after if a["update"] and a["update"]["sig"] == 0x406E3]
    check("the FIT points at exactly one update for this CPU", len(mine), 1)
    check("and it is the new revision", mine[0]["update"]["rev"], info["rev"])
    check("the other CPU's entry is untouched",
          [a["offset"] for a in after if a["update"]
           and a["update"]["sig"] == 0x806E9], [0xDE8800])
    check("the image is still 16 MB", len(new), 16 * 1024 * 1024)
    second = None
    try:
        mc.apply(new, blob, info)
    except mc.AlreadyCurrent as e:
        second = str(e)
    check("applying it twice says there is nothing to do", bool(second), True)
    check("and that is not an ordinary refusal",
          isinstance(mc.AlreadyCurrent("x"), mc.MicrocodeError), True)

    print("\nthe half-done state is inert")
    # The blob is written first, into erased space, and nothing points at it
    # until the FIT block is rewritten. So an image with only step 1 applied
    # must still describe the OLD revision - that is what makes a failed or
    # interrupted microcode write harmless.
    staged = bytearray(img)
    staged[p["blob_at"]:p["blob_at"] + len(blob)] = blob
    half = mc.describe(bytes(staged))
    hm = [h for h in half if h["update"] and h["update"]["sig"] == 0x406E3]
    check("after step 1 the table still names the old revision",
          hm[0]["update"]["rev"], this["update"]["rev"])
    check("and still points into the old blob", hm[0]["offset"], 0xDD0400)
    check("step 1 needs no erase: every byte it writes was 0xff",
          all(img[i] == 0xFF for i in range(p["blob_at"], p["blob_at"] + len(blob))),
          True)
    check("step 2 is one 4 KB block", len(p["erase_blocks"]), 1)
    check("and it is the block the table sits in",
          p["entry_at"] // mc.BLOCK * mc.BLOCK, p["erase_blocks"][0])
    # Step 2 must not undo step 1: the block it erases must not be the one the
    # new blob went into, or the erase would take the microcode with it.
    eb = p["erase_blocks"][0]
    check("step 2's erase does not touch the new blob",
          not (eb <= p["blob_at"] < eb + mc.BLOCK), True)
    check("nor anything step 1 wrote",
          not (p["blob_at"] <= eb < p["blob_at"] + len(blob)), True)
    # The FIT shares its 4 KB block with the start of the old blob, so the erase
    # clips that too. Harmless, but only because every byte of the block is put
    # back from the image we hold - so check that is the only difference in it.
    check("the old blob starts inside the erased block", eb <= 0xDD0400 < eb + mc.BLOCK,
          True)
    diff = [i for i in range(eb, eb + mc.BLOCK) if new[i] != img[i]]
    check("and every byte of it that changes is inside the 8-byte table entry",
          bool(diff) and min(diff) >= p["entry_at"] and max(diff) < p["entry_at"] + 8,
          True, show="%d bytes at +%d" % (len(diff), min(diff) - p["entry_at"]))
    check("so the rest of it is restored from the image, not guessed",
          new[eb:p["entry_at"]] == img[eb:p["entry_at"]]
          and new[p["entry_at"] + 8:eb + mc.BLOCK] == img[p["entry_at"] + 8:eb + mc.BLOCK],
          True)

    print("\nwhat it refuses")
    older = dict(info, rev=0x10)
    refuses("an older revision", lambda: mc.apply(img, blob, older))
    other = dict(info, sig=0x906EA)
    refuses("a CPU this BIOS has no microcode for", lambda: mc.apply(img, blob, other))
    wrongpf = dict(info, pf=0x01)
    refuses("a platform-flag mismatch", lambda: mc.apply(img, blob, wrongpf))
    refuses("a non-erased destination", lambda: mc.apply(img, blob, info, at=0xDD0400))
    refuses("an image that is not 16 MB", lambda: mc.apply(img[:1024], blob, info))
    bad = bytearray(blob)
    bad[60] ^= 0xFF                       # break the checksum
    refuses("a blob whose checksum is wrong",
            lambda: mc.read_blob_bytes(bytes(bad)) if hasattr(mc, "read_blob_bytes")
            else _refuse_bad(bytes(bad)))

    # The one window in this module that is not read off the image. Erased
    # bytes inside an NVRAM store are not spare space, they are the room the
    # firmware writes its next variable into - so a build that moved either of
    # them must be refused rather than written into.
    print("")
    print("the blob never lands inside an NVRAM store")
    was = mc.nvram_ranges
    try:
        spot = mc.place(img, len(blob))
        mc.nvram_ranges = lambda i: [(spot - 0x1000, spot + 0x4000)]
        refuses("erased space that belongs to a variable store",
                lambda: mc.place(img, len(blob)))
        refuses("and the whole update with it",
                lambda: mc.apply(img, blob, info))
        mc.nvram_ranges = lambda i: [(0xA00000, 0xA20000)]
        check("a store nowhere near it changes nothing",
              mc.place(img, len(blob)), spot)
    finally:
        mc.nvram_ranges = was

    print("")
    if FAILED:
        print("%d FAILED: %s" % (len(FAILED), ", ".join(FAILED)))
        return 1
    print("all checks passed")
    return 0


def _refuse_bad(bad):
    found = mc.updates_in(bad)
    if found:
        raise AssertionError("a broken checksum was accepted")
    raise mc.MicrocodeError("no update with a valid checksum")


if __name__ == "__main__":
    sys.exit(main())
