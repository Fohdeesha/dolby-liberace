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
RUNTIME_TMPDIR = ("%LOCALAPPDATA%\\dolby-liberator\\run"
                  if sys.platform.startswith("win") else None)

BLOBS = os.path.join(root, "liberator", "blobs")

# The hub-side scripts, the two static Linux binaries and the microcode go in
# every build - they are used on the hub, not here.
#
# Every blob named here is also pinned by sha256 in engine/blobs.py. A file
# listed there but missing from this list is not an error at build time and was
# not one at run time either - the microcode phase simply said it had nothing to
# write - so the check below makes it one.
datas = [
    (os.path.join(BLOBS, "hub"), "liberator/blobs/hub"),
    (os.path.join(BLOBS, "biosw"), "liberator/blobs"),
    (os.path.join(BLOBS, "flashrom-x86_64"), "liberator/blobs"),
    (os.path.join(BLOBS, "ucode-06-4e-03.bin"), "liberator/blobs"),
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
    datas.append((os.path.join(BLOBS, _uefitool), "liberator/blobs/" + _uefitool))
else:
    raise SystemExit("this build is missing %s" % os.path.join(BLOBS, _uefitool))

a = Analysis(
    [os.path.join(root, "dolby-liberator.py")],
    pathex=[root],
    binaries=[],
    datas=datas,
    hiddenimports=[
        "liberator.ui.gui",
        "liberator.ui.cliapp",
        "liberator.engine.bootorder",
        "liberator.engine.restore",
        "liberator.engine.provision",
    ],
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
    name="dolby-liberator",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    onefile=True,
    runtime_tmpdir=RUNTIME_TMPDIR,
)
