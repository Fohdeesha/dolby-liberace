"""Read, patch and write the hub's 16 MB SPI flash from inside Dolby OS.

Reading needs nothing but root. Writing needs BIOSWE set in BIOS_CNTL, which
sticks only while BIOS Lock is off (BLE = 0). Every change the fix makes is a
1 -> 0 bit change inside a live NVRAM store, so the write is a plain page
program: no erase, and a program that is interrupted or has to be repeated
cannot corrupt anything, because each page is written back with its own
unchanged bytes.
"""
import hashlib
import os
import time

from . import biosfix, blobs, util

HUB_DIR = "/usr/dolby/data/.dvh"
FLASH_SIZE = 16 * 1024 * 1024


def sha(data):
    return hashlib.sha256(data).hexdigest()


def compute_patch(image_bytes, keep_bios_lock=False, keep_pk=False):
    """(patched image, [(offset, old, new)], counts, log) for a dump."""
    return biosfix.compute_nvram_patch(image_bytes, keep_bios_lock, keep_pk)


# ------------------------------------------------------------------ on-hub
def stage_tools(ctl, flashrom_path):
    """Put the static flashrom on the hub and check it runs."""
    if not os.path.exists(flashrom_path):
        util.die("no flashrom binary at %s. It has to be a static build with the internal "
                 "programmer; pass one with --flashrom." % flashrom_path)
    want = os.path.getsize(flashrom_path)
    ctl.sh("mkdir -p %s" % HUB_DIR)
    have = ctl.sh("wc -c < %s/flashrom 2>/dev/null || echo 0" % HUB_DIR, check=False).strip()
    if have.isdigit() and int(have) == want:
        util.ok("flashrom is already on the hub")
    else:
        name = os.path.basename(flashrom_path)
        served = os.path.join(ctl.servedir, name)
        if os.path.abspath(flashrom_path) != os.path.abspath(served):
            with open(flashrom_path, "rb") as src, open(served, "wb") as dst:
                dst.write(src.read())
        res = ctl.call("fetch", timeout=300, url="/f/" + name,
                       path="%s/flashrom" % HUB_DIR, mode=0o755)
        if not res.get("ok"):
            raise RuntimeError("could not put flashrom on the hub: %s" % res.get("error"))
        util.ok("flashrom staged on the hub (%s)" % util.human(res["bytes"]))
    free = ctl.sh("df -k %s 2>/dev/null | tail -n 1" % HUB_DIR, check=False)
    try:
        kb = int(free.split()[3])
    except (IndexError, ValueError):
        kb = None
    if kb is not None:
        util.debug("%s has %s free" % (HUB_DIR, util.human(kb * 1024)))
        # A read and a write both land a 16 MB file here, and the run that
        # needs the most has one of each at once.
        if kb < 48 * 1024:
            util.warn("the unit has only %s free where the dumps go, and a read "
                      "and a write need 16 MB each" % util.human(kb * 1024))
    ver = ctl.sh("%s/flashrom --version 2>&1 | head -n 2" % HUB_DIR, check=False)
    util.info(ver.strip().splitlines()[0] if ver.strip() else "flashrom printed nothing")
    return ver


def read_flash(ctl, dest, label="flash", tries=3):
    """Read the whole chip and bring it back. Returns (bytes, sha256).

    Retried, because the read shares the bus with the management engine,
    which writes its own NVM whenever it feels like it. Measured on
    2026-12-05: `Transaction error between offset 0x00019b00 and 0x00019b3f`
    inside the ME region, twice running, on a chip that read perfectly a
    minute later. A read changes nothing, so trying again costs nothing.
    """
    remote = "%s/%s.bin" % (HUB_DIR, label)
    out = ""
    for attempt in range(1, tries + 1):
        out = ctl.sh("%s/flashrom -p internal -r %s 2>&1; echo rc=$?"
                     % (HUB_DIR, remote), timeout=600, check=False)
        util.debug(out.strip())
        if "rc=0" in out:
            break
        why = [ln for ln in out.splitlines()
               if "error" in ln.lower() or "failed" in ln.lower()]
        util.warn("the flash read failed (attempt %d of %d): %s"
                  % (attempt, tries, (why[0] if why else "no reason given")[:110]))
        if attempt < tries:
            util.info("giving the management engine a moment to let go of the bus")
            time.sleep(15)
    if "rc=0" not in out:
        raise RuntimeError("flashrom read failed %d times:\n%s" % (tries, out))
    name = os.path.basename(dest)
    res = ctl.call("upload", timeout=900, path=remote, name=name)
    if not res.get("ok"):
        raise RuntimeError("the agent could not upload the dump: %s" % res.get("error"))
    # Taken off the unit as soon as it is here. A full run reads the chip up
    # to six times and writes it twice, and every one of those was a 16 MB
    # file left in the unit's own storage until the run tidied up at the end -
    # 128 MB on a partition nothing says the size of, and needless wear on it.
    ctl.sh("rm -f %s" % remote, timeout=60, check=False)
    uploaded = os.path.join(ctl.uploaddir, name)
    with open(uploaded, "rb") as f:
        data = f.read()
    if len(data) != FLASH_SIZE:
        raise RuntimeError("the dump is %d bytes, expected %d" % (len(data), FLASH_SIZE))
    if os.path.abspath(uploaded) != os.path.abspath(dest):
        # The agent always uploads into the working folder, named after where
        # it is going. Copying and leaving the original there meant every
        # backup existed twice, 16 MB each, and the spare copy sat in a folder
        # nobody is told about. Written across and then dropped - not renamed,
        # because the destination can be on another drive.
        with open(dest, "wb") as f:
            f.write(data)
        try:
            os.unlink(uploaded)
        except OSError:
            pass
    digest = sha(data)
    util.ok("read %s from the chip, sha256 %s" % (util.human(len(data)), digest[:16]))
    return data, digest


def bios_cntl(ctl):
    """The hub's facts, with BIOS_CNTL in them.

    BIOS_CNTL needs the staged C helper - the register is in a PCI function the
    kernel does not enumerate - so this makes sure that is there first.
    """
    stage_spi(ctl)
    res = ctl.call("facts", timeout=40)
    if not res.get("ok"):
        raise RuntimeError("could not read BIOS_CNTL: %s" % res.get("error"))
    if res.get("bios_cntl") is None:
        raise RuntimeError("the agent still cannot read BIOS_CNTL: %s"
                           % res.get("bios_cntl_error"))
    return res


def set_biosw(ctl, enable):
    """BIOSWE, which the agent can only reach through the staged C helper."""
    stage_spi(ctl)
    res = ctl.call("biosw", timeout=40, enable=bool(enable))
    if not res.get("ok"):
        raise RuntimeError("could not change BIOSWE: %s" % res.get("error"))
    return res


def write_image(ctl, image, label="patched", ifd_bios_only=True):
    """Program `image` (16 MB bytes) onto the chip and let flashrom verify it."""
    if len(image) != FLASH_SIZE:
        raise ValueError("image is %d bytes, expected %d" % (len(image), FLASH_SIZE))
    name = "%s.bin" % label
    with open(os.path.join(ctl.servedir, name), "wb") as f:
        f.write(image)
    remote = "%s/%s" % (HUB_DIR, name)
    res = ctl.call("fetch", timeout=600, url="/f/" + name, path=remote)
    if not res.get("ok"):
        raise RuntimeError("could not put the image on the hub: %s" % res.get("error"))
    got = ctl.sh("sha256sum %s | cut -d' ' -f1" % remote, timeout=180).strip()
    if got != sha(image):
        raise RuntimeError("the image on the hub hashes %s, expected %s" % (got, sha(image)))
    util.ok("image on the hub, hash matches")

    # -N verifies the region that was written instead of the whole chip, which
    # matters because the ME region is ours to leave alone
    scope = "--ifd -i bios -N" if ifd_bios_only else ""
    out = ctl.sh("%s/flashrom -p internal %s -w %s 2>&1; echo rc=$?"
                 % (HUB_DIR, scope, remote), timeout=900, check=False)
    util.debug(out.strip())
    ctl.sh("rm -f %s" % remote, timeout=60, check=False)
    return out


def write_region(ctl, image, name, start, end, timeout=1800):
    """Program one named range of `image`, erasing as needed, and verify it.

    Used by the two writes that need an erase: the DXE volume in full mode, and
    the one 4 KB block holding the firmware's startup table when the microcode is
    repointed. Everything else this tool writes only clears bits and goes through
    the SMM window instead.

    flashrom does the erase, the write and the verify, and the layout keeps it
    inside the one range - which is the whole point here, because the ranges
    either side of it hold the microcode the processor reads at reset.

    This needs BIOS Lock already off in hardware, so it only runs after the
    NVRAM fix and a reboot.
    """
    if len(image) != FLASH_SIZE:
        raise ValueError("image is %d bytes, expected %d" % (len(image), FLASH_SIZE))
    label = "full"
    fname = "%s.bin" % label
    with open(os.path.join(ctl.servedir, fname), "wb") as f:
        f.write(image)
    layout = "%08x:%08x %s\n" % (start, end, name)
    with open(os.path.join(ctl.servedir, "layout.txt"), "w", newline="\n") as f:
        f.write(layout)

    remote = "%s/%s" % (HUB_DIR, fname)
    res = ctl.call("fetch", timeout=900, url="/f/" + fname, path=remote)
    if not res.get("ok"):
        raise RuntimeError("could not put the image on the hub: %s" % res.get("error"))
    got = ctl.sh("sha256sum %s | cut -d' ' -f1" % remote, timeout=300).strip()
    if got != sha(image):
        raise RuntimeError("the image on the hub hashes %s, expected %s" % (got, sha(image)))
    res = ctl.call("fetch", timeout=120, url="/f/layout.txt",
                   path="%s/layout.txt" % HUB_DIR)
    if not res.get("ok"):
        raise RuntimeError("could not stage the layout: %s" % res.get("error"))
    util.ok("image and layout on the hub, hash matches")

    out = ctl.sh("%s/flashrom -p internal -l %s/layout.txt -i %s -w %s 2>&1; echo rc=$?"
                 % (HUB_DIR, HUB_DIR, name, remote), timeout=timeout, check=False)
    util.debug(out.strip())
    ctl.sh("rm -f %s" % remote, timeout=60, check=False)
    return out


def stage_helper(ctl, remote_name):
    blob = blobs.read("hub", remote_name)
    with open(os.path.join(ctl.servedir, remote_name), "wb") as f:
        f.write(blob)
    res = ctl.call("fetch", timeout=120, url="/f/" + remote_name,
                   path="%s/%s" % (HUB_DIR, remote_name), mode=0o755)
    if not res.get("ok"):
        raise RuntimeError("could not stage %s: %s" % (remote_name, res.get("error")))
    return res


# ------------------------------------------------- writing through the SPI controller
def stage_spi(ctl, flashrom_path=None):
    """The SPI writer and the one C helper it cannot do without.

    BIOS_CNTL lives at 00:1f.5 offset 0xDC, a function the firmware leaves out
    of the kernel's PCI enumeration, so it can only be reached with a 32-bit
    port write that Python has no way to make. `biosw` is that.
    """
    ctl.sh("mkdir -p %s" % HUB_DIR)
    stage_helper(ctl, "spi.py")
    with open(os.path.join(ctl.servedir, "biosw"), "wb") as f:
        f.write(blobs.read("biosw"))
    res = ctl.call("fetch", timeout=180, url="/f/biosw", path="%s/biosw" % HUB_DIR, mode=0o755)
    if not res.get("ok"):
        raise RuntimeError("could not stage the biosw helper: %s" % res.get("error"))
    stage_helper(ctl, "smm.py")
    stage_helper(ctl, "afu.py")
    if flashrom_path:
        stage_tools(ctl, flashrom_path)


def desc_write(ctl, local_image, timeout=900):
    """Erase and rewrite the 4 KB block the flash descriptor lives in.

    The only write here that is not erase-free. BIOS Lock leaves the descriptor
    writable, and the descriptor is what says where the BIOS region is, so this
    is what makes a locked unit's NVRAM reachable. Everything after the erase
    happens in one call on the hub, because a board with a blank descriptor does
    not boot.
    """
    stage_spi(ctl)
    with open(local_image, "rb") as f:
        blob = f.read()
    if len(blob) != 0x1000:
        raise ValueError("%s is %d bytes, the descriptor block is 4096"
                         % (local_image, len(blob)))
    if blob[0x10:0x14] != b"\x5a\xa5\xf0\x0f":
        raise ValueError("%s has no descriptor signature at 0x10" % local_image)
    name = "desc.bin"
    with open(os.path.join(ctl.servedir, name), "wb") as f:
        f.write(blob)
    remote = "%s/%s" % (HUB_DIR, name)
    res = ctl.call("fetch", timeout=180, url="/f/" + name, path=remote)
    if not res.get("ok"):
        raise RuntimeError("could not put the descriptor on the hub: %s" % res.get("error"))
    got = ctl.sh("sha256sum %s | cut -d' ' -f1" % remote, timeout=120).strip()
    if got != sha(blob):
        raise RuntimeError("the image on the hub hashes %s, expected %s"
                           % (got, sha(blob)))
    util.ok("descriptor image on the hub, hash matches")
    return ctl.sh("%s %s/spi.py descwrite %s 2>&1; echo rc=$?"
                  % (ctl.python, HUB_DIR, remote),
                  timeout=timeout, check=False)


def spi_info(ctl, flashrom_path=None):
    """Register and lock state of the SPI controller, read on the hub."""
    stage_spi(ctl, flashrom_path)
    return ctl.sh("%s %s/spi.py info 2>&1" % (ctl.python, HUB_DIR),
                  timeout=180, check=False)


def spi_dutycycle(ctl, seconds=2.0):
    """How much of the time BIOSWE can be held at 1, which is what the race needs."""
    stage_spi(ctl)
    return ctl.sh("%s %s/spi.py dutycycle %.1f 2>&1"
                  % (ctl.python, HUB_DIR, seconds),
                  timeout=max(180, int(seconds) + 90), check=False)


def spi_patch(ctl, patch, tries=4000, timeout=900):
    """Program a bit-clearing byte patch straight through the SPI controller.

    This is the writer that works with BIOS Lock on, where flashrom refuses
    before it starts. Each byte is one write cycle followed by a read-back, and a
    cycle that the chipset blocks changes nothing, so it is simply retried.
    """
    stage_spi(ctl)
    text = "".join("%#09x %#04x %#04x\n" % e for e in patch)
    with open(os.path.join(ctl.servedir, "patch.txt"), "w", newline="\n") as f:
        f.write(text)
    res = ctl.call("fetch", timeout=120, url="/f/patch.txt", path="%s/patch.txt" % HUB_DIR)
    if not res.get("ok"):
        raise RuntimeError("could not put the patch on the hub: %s" % res.get("error"))
    out = ctl.sh("%s %s/spi.py patch %s/patch.txt %d %d 2>&1; echo rc=$?"
                 % (ctl.python, HUB_DIR, HUB_DIR, tries, timeout - 120),
                 timeout=timeout, check=False)
    return out


def afu_patch(ctl, patch, timeout=900):
    """Program a bit-clearing byte patch through the firmware's own flash service.

    The only writer that works with BIOS Lock on. SmiFlash's software SMI runs
    the write inside SMM, where the firmware's flash driver sets BIOSWE and
    InSMM.STS for itself, so the lock never comes into it. Nothing is erased
    and nothing about the descriptor changes.
    """
    stage_spi(ctl)
    text = "".join("%#09x %#04x %#04x\n" % e for e in patch)
    with open(os.path.join(ctl.servedir, "afupatch.txt"), "w", newline="\n") as f:
        f.write(text)
    remote = "%s/afupatch.txt" % HUB_DIR
    res = ctl.call("fetch", timeout=120, url="/f/afupatch.txt", path=remote)
    if not res.get("ok"):
        raise RuntimeError("could not put the patch on the hub: %s" % res.get("error"))
    return ctl.sh("%s %s/afu.py program %s 2>&1; echo rc=$?"
                  % (ctl.python, HUB_DIR, remote),
                  timeout=timeout, check=False)


def afu_read(ctl, offset, n=64):
    """Read through the firmware's flash service. A safe probe of the channel."""
    stage_spi(ctl)
    return ctl.sh("%s %s/afu.py read %#x %d 2>&1"
                  % (ctl.python, HUB_DIR, offset, n),
                  timeout=180, check=False)


def parse_spi_result(out):
    """(programmed, already, failed, cycles) from the writer's RESULT line."""
    for line in out.splitlines():
        if line.startswith("RESULT"):
            got = {}
            for part in line.split()[1:]:
                k, _, v = part.partition("=")
                got[k] = int(v)
            return (got.get("programmed", 0), got.get("already", 0),
                    got.get("failed", -1), got.get("cycles", 0))
    return (0, 0, -1, 0)


def patch_status(current, patch):
    """How many of the patch's byte changes are already on the chip."""
    applied = sum(1 for off, old, new in patch if current[off] == new)
    stale = [(off, old, new, current[off]) for off, old, new in patch if current[off] != new]
    return applied, stale
