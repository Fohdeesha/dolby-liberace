# -*- mode: python ; coding: utf-8 -*-
"""One file, no Python needed on the machine that runs it.

The staged files - flashrom, the biosw helper, the hub-side scripts - are data
rather than code: they are read and sent to the hub, never imported. PyInstaller
unpacks them beside the program and `engine/blobs.py` finds them through
sys._MEIPASS.

Console subsystem on purpose, including on Windows: with no arguments the
program opens its window, and the console beside it shows the same progress. For
a tool that rewrites firmware, being able to see what it is doing matters more
than a tidy taskbar.
"""
import os
import sys

root = os.path.abspath(os.path.join(SPECPATH, ".."))

# A one-file build unpacks itself at every start and deletes it again on a clean
# exit - but a crash or a kill leaves the whole tree behind, and on Windows the
# default place for that is the user's Temp folder, where every file left lying
# about is paid for in logon time. So it unpacks inside the program's own data
# folder instead, where leftovers are findable and are not walked at sign-in.
# Only Windows needs redirecting: the bootloader expands %VAR% there but leaves
# `~` alone on POSIX, where it would make a directory actually called "~" in
# whatever folder the program was started from. Linux keeps the default /tmp,
# which costs nothing and is cleared at boot.
RUNTIME_TMPDIR = ("%LOCALAPPDATA%\\dolby-liberace\\run"
                  if sys.platform.startswith("win") else None)

def _all_modules():
    """Every module under liberace, found by walking the tree.

    Not `collect_submodules`, which has to import the package to enumerate it
    and quietly returns less than everything when it cannot - it missed
    `engine.diagnose` and the build shipped without it. Walking the directory
    cannot fail that way.
    """
    out = []
    base = os.path.join(root, "liberace")
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = [d for d in dirnames if d not in ("__pycache__", "blobs")]
        for name in filenames:
            if not name.endswith(".py"):
                continue
            rel = os.path.relpath(os.path.join(dirpath, name), root)
            mod = rel[:-3].replace(os.sep, ".")
            if mod.endswith(".__init__"):
                mod = mod[:-9]
            out.append(mod)
    if "liberace.engine.diagnose" not in out:
        raise SystemExit("the module walk found nothing; the build would ship broken")
    return sorted(set(out))


BLOBS = os.path.join(root, "liberace", "blobs")

# The hub-side scripts, the two static Linux binaries and the microcode go in
# every build - they are used on the hub, not here.
#
# Every blob named here is also pinned by sha256 in engine/blobs.py. A file
# listed there but missing from this list is not an error at build time and was
# not one at run time either - the microcode phase simply said it had nothing to
# write - so the check below makes it one.
datas = [
    (os.path.join(BLOBS, "hub"), "liberace/blobs/hub"),
    (os.path.join(BLOBS, "biosw"), "liberace/blobs"),
    (os.path.join(BLOBS, "hubpython.tar.gz"), "liberace/blobs"),
    (os.path.join(BLOBS, "flashrom-x86_64"), "liberace/blobs"),
    (os.path.join(BLOBS, "ucode-06-4e-03.bin"), "liberace/blobs"),
    (os.path.join(BLOBS, "splash.jpg"), "liberace/blobs"),
]
for src, _dest in datas:
    if not os.path.exists(src):
        raise SystemExit("this build is missing %s" % src)
# UEFIExtract and UEFIReplace, one pair per platform. Windows uses LongSoft's
# published binaries; Linux uses a pair built from source, because LongSoft
# publish no Linux UEFIReplace - it lives only on the `old_engine` branch. Both
# are statically linked on Linux, so there is nothing to install and nothing to
# put on the loader's path.
_uefitool = "uefitool" if sys.platform.startswith("win") else "uefitool-linux"
if os.path.isdir(os.path.join(BLOBS, _uefitool)):
    datas.append((os.path.join(BLOBS, _uefitool), "liberace/blobs/" + _uefitool))
else:
    raise SystemExit("this build is missing %s" % os.path.join(BLOBS, _uefitool))

a = Analysis(
    [os.path.join(root, "dolby-liberace.py")],
    pathex=[root],
    binaries=[],
    datas=datas,
    # Everything under liberace, found rather than listed. Several modules are
    # imported inside the function that uses them - to keep startup quick and
    # to let one of them be missing without breaking the rest - and PyInstaller
    # cannot see those. A hand-written list of them went stale the first time a
    # module was added, and the build shipped without it.
    hiddenimports=_all_modules(),
    hookspath=[],
    runtime_hooks=[],
    excludes=["matplotlib", "numpy", "PIL", "pytest", "setuptools", "pip"],
    noarchive=False,
)
pyz = PYZ(a.pure, a.zipped_data)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    name="dolby-liberace",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    onefile=True,
    runtime_tmpdir=RUNTIME_TMPDIR,
)
