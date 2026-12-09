"""Make a unit with no display boot a USB stick.

After the BIOS fix, Secure Boot is off and the firmware will happily run an
unsigned loader - but the boot order still points at the eMMC, and there is no
practical way to reach the boot menu on a box with no display and no keyboard.
So one entry is added that matches any removable device carrying a standard
fallback loader, and put first.

The work happens on the hub in `bootvar.py`; this side stages it, keeps the
original boot order so the change can be undone, and checks the firmware
actually kept what was written.
"""
import re

from . import log, stage

ORDER_RE = re.compile(r"BootOrder hex:\s*([0-9a-fA-F]*)")
DESC = "USB Device"


def _run(ctl, args, timeout=120):
    return ctl.sh("%s %s/bootvar.py %s 2>&1"
                  % (ctl.python, stage.HUB_DIR, args),
                  timeout=timeout, check=False)


def show(ctl):
    stage.stage_helper(ctl, "bootvar.py")
    return _run(ctl, "show")


def current_order(text):
    m = ORDER_RE.search(text or "")
    return m.group(1).lower() if m else None


def make_removable_first(ctl, st, desc=DESC):
    """Add a removable-media-first boot entry. Returns True when it stuck."""
    log.step("making removable media the first boot choice")
    stage.stage_helper(ctl, "bootvar.py")

    before = _run(ctl, "show")
    for line in before.strip().splitlines():
        log.info(line)
    order = current_order(before)
    if order is None:
        log.warn("could not read BootOrder, so the boot order is left alone. The unit "
                 "still boots whatever it booted before; attach a display to change it.")
        return False
    if not st.get("boot_order_original"):
        # kept so the change can be undone later
        st.set(boot_order_original=order)
        log.info("original boot order kept: %s" % order)

    out = _run(ctl, "removable-first %s" % _quote(desc))
    for line in out.strip().splitlines():
        log.info(line)
    if "OK the next boot will try removable media" in out:
        st.set(boot_order_set=True)
        log.ok("the next boot will try a USB stick with EFI/BOOT/BOOTX64.EFI, and fall "
               "back to the eMMC if there is none")
        log.info("this firmware rebuilds the boot order on every boot and puts our entry "
                 "last, so this is a one-shot - which is what booting an installer wants")
        return True
    log.warn("the boot order was not changed; the unit boots as it did before")
    return False


def keep_this_os(ctl):
    """Make the next boot come back to what the unit is running now.

    For the reboot in the middle of a run, which is the first boot with Secure
    Boot off and therefore the first one an attached USB stick can win.
    """
    stage.stage_helper(ctl, "bootvar.py")
    out = _run(ctl, "keep-this-os")
    for line in out.strip().splitlines():
        log.info(line)
    return "OK the next boot is" in out


def clear_next(ctl):
    """Take the one-shot override away again."""
    stage.stage_helper(ctl, "bootvar.py")
    out = _run(ctl, "clear-next")
    for line in out.strip().splitlines():
        log.info(line)
    return "removed" in out or "not set" in out


def restore_order(ctl, st):
    """Put the boot order back to what it was before this tool touched it."""
    order = st.get("boot_order_original")
    if not order:
        log.info("no original boot order was recorded, so there is nothing to put back")
        return False
    stage.stage_helper(ctl, "bootvar.py")
    out = _run(ctl, "set-order %s" % order)
    for line in out.strip().splitlines():
        log.info(line)
    st.set(boot_order_set=False)
    return True


def _quote(s):
    return '"%s"' % s.replace('"', '')
