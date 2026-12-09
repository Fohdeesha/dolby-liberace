"""Finding the files that get staged on the hub, from source or from a bundle.

PyInstaller unpacks a one-file build into a temporary directory and points
``sys._MEIPASS`` at it, so the same lookup has to work either way.

The two binaries are pinned by sha256. `biosw` especially: a stale copy left by
a directory sync once produced hours of behaviour that looked intermittent and
was really two different helpers, so it is checked every time rather than
trusted because the name matches.
"""
import hashlib
import os
import sys

from . import util

SHA256 = {
    "biosw": "658c33177426af44508e5530f566626ddb8a6c844180b14f0757786bf8dcae0f",
    # A portable CPython 3.11.18, trimmed by build/hubpython.sh, for a
    # firmware that ships no interpreter: WAE 67 has none at all, and the
    # agent and the whole flash chain are Python. It needs GLIBC_2.17,
    # which any glibc Yocto has.
    "hubpython.tar.gz":
        "7b0e22c6cf3bf41ad157645ee32033c7817c037d371a42114b5a312486d1ffa9",
    "flashrom-x86_64": "f7b86570870fdfd893c4a98c544e983c6019d3827c6e2e574ee713fec7534bb9",
    # Intel microcode for CPUID 0x406E3, revision 0xF0, 2021-11-12, as shipped by
    # Debian in intel-microcode 3.20251111. The CPU verifies its own signature on
    # it; this hash is only here so a corrupted copy is caught before it reaches
    # the part of the flash the processor reads at reset.
    "ucode-06-4e-03.bin":
        "2bbc1de08a66818f3f30f91e398d4ce0653a0a135954d4b12a9fe24d4da90819",
}


def root():
    base = getattr(sys, "_MEIPASS", None)
    if base:
        return os.path.join(base, "liberace", "blobs")
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(os.path.dirname(here), "blobs")


def path(*parts):
    return os.path.join(root(), *parts)


def read(*parts):
    """The bytes of a staged file, with its hash checked when one is pinned."""
    p = path(*parts)
    if not os.path.exists(p):
        util.die("a file this tool needs is missing from the build: %s" % p)
    with open(p, "rb") as f:
        blob = f.read()
    want = SHA256.get(parts[-1])
    if want:
        got = hashlib.sha256(blob).hexdigest()
        if got != want:
            util.die("%s is not the build's own copy (sha256 %s, expected %s). Refusing to "
                     "stage it." % (parts[-1], got[:16], want[:16]))
    return blob


def hub_scripts():
    return ["spi.py", "smm.py", "afu.py"]
