#!/usr/bin/env python3
"""Read and write UEFI boot variables from inside Dolby OS, through efivarfs.

Runs on the hub, so Python 3.5: no f-strings.

The point of it is to make a unit with no display boot a USB stick. A Boot####
entry whose device path is a **short-form file path node** - just
``\\EFI\\BOOT\\BOOTX64.EFI`` with no hardware path in front of it - is matched by
the firmware against every removable device it can see, so one entry covers any
stick carrying a standard fallback loader and falls through to the eMMC when
there is none. No stick has to be present when it is written.

efivarfs details that matter:

  * a variable file is 4 bytes of attributes little-endian followed by the data,
    and it has to be written in one single write;
  * the kernel marks existing variable files immutable, so the flag has to be
    cleared with FS_IOC_SETFLAGS before writing one. A new name can just be
    created;
  * writing these goes through the firmware's own SMM variable service, which is
    why it works whether or not BIOS Lock is on.

usage: bootvar.py show
       bootvar.py removable-first [description]
       bootvar.py set-order <hex>
       bootvar.py clear-next
"""
import fcntl
import os
import struct
import subprocess
import sys

EFIVARS = "/sys/firmware/efi/efivars"
GLOBAL = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
NV_BS_RT = 0x7
LOAD_OPTION_ACTIVE = 0x1
FS_IOC_GETFLAGS = 0x80086601
FS_IOC_SETFLAGS = 0x40086602
FS_IMMUTABLE_FL = 0x10
LOADER = "\\EFI\\BOOT\\BOOTX64.EFI"


def try_run(*argv):
    """Run a command if it exists at all. Returns True when it succeeded.

    The hub has no `modprobe`, and a missing binary makes subprocess raise
    rather than return non-zero - which took this script down the first time.
    Nothing here is required, so a failure is just a False.
    """
    try:
        return subprocess.call(list(argv)) == 0
    except (OSError, ValueError):
        return False


def load_module(name):
    """Ask for a kernel module by whatever means this box has, if any."""
    for argv in (("modprobe", name), ("busybox", "modprobe", name),
                 ("insmod", name)):
        if try_run(*argv):
            return True
    return False


def ensure_mounted():
    with open("/proc/mounts") as f:
        if "efivarfs" in f.read():
            return True
    if not os.path.isdir(EFIVARS):
        print("no %s, so this kernel has no EFI variable interface" % EFIVARS)
        return False
    # the module may be present but not loaded, and filesystem autoloading
    # is not something to rely on from a 2020 Yocto kernel. None of this is
    # required - mounting may well work on its own.
    load_module("efivarfs")
    # busybox mount returns 0 even when it fails, so /proc/mounts is the check
    try_run("mount", "-t", "efivarfs", "efivarfs", EFIVARS)
    with open("/proc/mounts") as f:
        mounted = "efivarfs" in f.read()
    if not mounted:
        print("efivarfs would not mount on %s" % EFIVARS)
    return mounted


def path_for(name):
    return os.path.join(EFIVARS, "%s-%s" % (name, GLOBAL))


def read_var(name):
    p = path_for(name)
    if not os.path.exists(p):
        return None, None
    with open(p, "rb") as f:
        blob = f.read()
    if len(blob) < 4:
        return None, None
    return struct.unpack_from("<I", blob, 0)[0], blob[4:]


def unlock_file(p):
    try:
        fd = os.open(p, os.O_RDONLY)
    except OSError:
        return
    try:
        cur = struct.unpack("I", fcntl.ioctl(fd, FS_IOC_GETFLAGS, struct.pack("I", 0)))[0]
        if cur & FS_IMMUTABLE_FL:
            fcntl.ioctl(fd, FS_IOC_SETFLAGS, struct.pack("I", cur & ~FS_IMMUTABLE_FL))
    except (OSError, IOError):
        pass
    finally:
        os.close(fd)


def write_var(name, data, attrs=NV_BS_RT):
    p = path_for(name)
    if os.path.exists(p):
        unlock_file(p)
    blob = struct.pack("<I", attrs) + data
    fd = os.open(p, os.O_WRONLY | os.O_CREAT, 0o644)
    try:
        n = os.write(fd, blob)
    finally:
        os.close(fd)
    if n != len(blob):
        raise IOError("short write to %s: %d of %d" % (name, n, len(blob)))
    return True


def load_option(description, loader=LOADER):
    """An EFI_LOAD_OPTION with a short-form file path and nothing else."""
    desc = description.encode("utf-16-le") + b"\x00\x00"
    fp = loader.encode("utf-16-le") + b"\x00\x00"
    node = struct.pack("<BBH", 0x04, 0x04, 4 + len(fp)) + fp
    end = struct.pack("<BBH", 0x7F, 0xFF, 4)
    paths = node + end
    return struct.pack("<IH", LOAD_OPTION_ACTIVE, len(paths)) + desc + paths


def order():
    attrs, data = read_var("BootOrder")
    if data is None:
        return []
    return list(struct.unpack("<%dH" % (len(data) // 2), data[:len(data) // 2 * 2]))


def describe(num):
    attrs, data = read_var("Boot%04X" % num)
    if data is None:
        return None
    try:
        desc = data[6:]
        end = desc.index(b"\x00\x00")
        # a UTF-16 string ends on an even boundary
        if end % 2:
            end += 1
        return desc[:end].decode("utf-16-le", "replace")
    except (ValueError, IndexError):
        return "?"


def existing():
    out = {}
    for fn in os.listdir(EFIVARS):
        if fn.startswith("Boot") and fn.endswith("-" + GLOBAL):
            tag = fn[4:fn.index("-")]
            if len(tag) == 4:
                try:
                    out[int(tag, 16)] = fn
                except ValueError:
                    pass
    return out


def cmd_show():
    print("efivarfs mounted: %s" % ensure_mounted())
    cur = order()
    attrs, nxt = read_var("BootNext")
    if nxt and len(nxt) >= 2:
        n = struct.unpack("<H", nxt[:2])[0]
        print("BootNext: %04X  %s" % (n, describe(n) or "(no such entry)"))
    else:
        # the firmware deletes it once it has used it, so absent after a boot
        # means it was honoured
        print("BootNext: not set")
    print("BootOrder: %s" % " ".join("%04X" % n for n in cur))
    print("BootOrder hex: %s" % "".join("%04x" % n for n in cur))
    for n in cur:
        print("  Boot%04X  %s" % (n, describe(n)))
    extra = sorted(set(existing()) - set(cur))
    for n in extra:
        print("  Boot%04X  %s   (not in BootOrder)" % (n, describe(n)))
    return 0


def find_ours(desc):
    for n, fn in sorted(existing().items()):
        if describe(n) == desc:
            return n
    return None


def cmd_removable_first(desc="USB Device"):
    """Point the next boot at removable media.

    BootOrder is set as well, but it is **not** what makes this work: this
    firmware rebuilds BootOrder on every boot and puts our entry last. Measured
    on 2026-12-05 - written 200000010002, read back 000100022000 after one
    reboot. `BootNext` is the firmware's own one-shot override, it is honoured,
    and for booting an installer once it is the better thing anyway.
    """
    if not ensure_mounted():
        print("efivarfs is not available; cannot touch boot variables")
        return 1
    before = order()
    print("BootOrder before: %s" % "".join("%04x" % n for n in before))

    num = find_ours(desc)
    if num is None:
        used = set(existing())
        num = next(i for i in range(0x2000, 0x3000) if i not in used)
        write_var("Boot%04X" % num, load_option(desc))
        print("wrote Boot%04X %s -> %s" % (num, desc, LOADER))
    else:
        print("Boot%04X already holds %s" % (num, desc))

    # the one that is actually honoured
    write_var("BootNext", struct.pack("<H", num))
    nxt = read_var("BootNext")[1]
    if nxt and struct.unpack("<H", nxt[:2])[0] == num:
        print("BootNext is Boot%04X" % num)
        print("OK the next boot will try removable media")
    else:
        print("BootNext did not stay set")
        return 1

    # and BootOrder too, which costs nothing even though this firmware reorders
    # it on the next boot
    want = [num] + [n for n in before if n != num]
    if want != before:
        write_var("BootOrder", struct.pack("<%dH" % len(want), *want))
        print("BootOrder after:  %s" % "".join("%04x" % n for n in order()))
        print("NOTE this firmware rebuilds BootOrder on boot and puts ours last, "
              "so BootNext above is what makes the next boot work")
    return 0


def cmd_clear_next():
    """Take BootNext away again, so the next boot is the ordinary one."""
    if not ensure_mounted():
        return 1
    attrs, data = read_var("BootNext")
    if data is None:
        print("BootNext is not set")
        return 0
    path = path_for("BootNext")
    unlock_file(path)
    try:
        os.unlink(path)
        print("BootNext removed")
    except OSError as e:
        print("could not remove BootNext: %s" % e)
        return 1
    return 0


def cmd_keep_this_os():
    """Point the next boot at whatever this unit is running right now.

    For the one reboot in the middle of a run. That reboot is the first boot
    of the unit's life with Secure Boot off, so a bootable USB stick the
    firmware refused on every earlier boot starts on it instead of Dolby OS -
    measured on K0005169 on 2026-12-09, which went into a CachyOS installer
    and needed somebody standing at it.

    `BootCurrent` is the entry the firmware used for the boot this code is
    running in, so by definition it is Dolby OS. Copying it to `BootNext`
    forces the next boot back here whatever is plugged in, and the firmware
    deletes `BootNext` once it has used it, so nothing is left behind. Better
    than matching a description: his eMMC entry is Boot0001 and Jon's is
    Boot0002, and neither name is guaranteed.
    """
    if not ensure_mounted():
        return 1
    attrs, data = read_var("BootCurrent")
    if data is None or len(data) < 2:
        print("BootCurrent is not readable, so the next boot is left alone")
        return 1
    num = struct.unpack("<H", data[:2])[0]
    write_var("BootNext", struct.pack("<H", num))
    attrs, back = read_var("BootNext")
    if not back or len(back) < 2 or struct.unpack("<H", back[:2])[0] != num:
        print("BootNext would not take Boot%04X" % num)
        return 1
    print("OK the next boot is Boot%04X %s, which is what is running now"
          % (num, describe(num) or "(no description)"))
    return 0


def cmd_set_order(hexstr):
    if not ensure_mounted():
        return 1
    nums = [int(hexstr[i:i + 4], 16) for i in range(0, len(hexstr), 4)]
    write_var("BootOrder", struct.pack("<%dH" % len(nums), *nums))
    print("BootOrder now: %s" % "".join("%04x" % n for n in order()))
    return 0


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    cmd = sys.argv[1]
    if cmd == "show":
        return cmd_show()
    if cmd == "removable-first":
        return cmd_removable_first(sys.argv[2] if len(sys.argv) > 2 else "USB Device")
    if cmd == "set-order":
        return cmd_set_order(sys.argv[2])
    if cmd == "clear-next":
        return cmd_clear_next()
    if cmd == "keep-this-os":
        return cmd_keep_this_os()
    print("unknown command %s" % cmd)
    return 2


if __name__ == "__main__":
    sys.exit(main())
