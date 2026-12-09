"""The staged scripts have to run on the hub's Python 3.5.

They are shipped as data and only ever run on the unit, so a syntax error in one
shows up at the worst possible moment - half way through a run, as a job that
produced nothing. The host's Python is far newer and will happily parse things
3.5 cannot, so the check is on the syntax tree, not on whether it imports.

What 3.5 does not have, and these must not use: f-strings (3.6), the walrus
operator (3.8), positional-only markers (3.8), `async`/`await` as reserved words
in the 3.7 sense, variable annotations (3.6), and `yield from` is fine but
`async for` is not.

usage: python -I tests/test_hubscripts.py
"""
import ast
import io
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from liberace.engine import blobs  # noqa: E402

FAILED = []


def _load(name):
    """Import a staged hub script by path, without installing it anywhere."""
    import importlib.util
    path = blobs.path("hub", name)
    spec = importlib.util.spec_from_file_location("hub_" + name[:-3], path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# node class name -> what version introduced it, for the message
TOO_NEW = {
    "JoinedStr": "f-string (3.6)",
    "FormattedValue": "f-string (3.6)",
    "NamedExpr": "walrus := (3.8)",
    "AnnAssign": "variable annotation (3.6)",
    "AsyncFor": "async for (3.5.3+/3.6)",
    "Starred_kw": "",
}


def check(name, got, want):
    ok = got == want
    print("  %-44s %-18s %s" % (name, got, "ok" if ok else "WANTED %s" % (want,)))
    if not ok:
        FAILED.append(name)


def offenders(path):
    src = io.open(path, encoding="utf-8").read()
    try:
        tree = ast.parse(src)
    except SyntaxError as e:
        return ["does not parse at all: %s" % e]
    out = []
    for node in ast.walk(tree):
        why = TOO_NEW.get(node.__class__.__name__)
        if why:
            out.append("%s on line %s" % (why, getattr(node, "lineno", "?")))
        # posonlyargs exists on 3.8+ ASTs; using it means 3.8 syntax
        if isinstance(node, ast.arguments) and getattr(node, "posonlyargs", None):
            out.append("positional-only arguments (3.8) on line %s"
                       % getattr(node, "lineno", "?"))
    return out


def the_writer_programs_what_it_was_told_to():
    """Run `spi.py`'s programming loop against a fake chip.

    The loop is the one thing in that file that can be exercised here, and it
    is the one that matters: it decides which bytes reach somebody's flash.
    Written after a hardware run found `_program` raising `NameError` on its
    first byte, because it had been split out of `patch()` without the SPI
    object it reads through - a split no syntax check could see.
    """
    print("")
    print("the writer programs what it was told to")
    mod = _load("spi.py")

    class Chip:
        def __init__(self, at):
            self.mem = dict(at)
            self.programmed = []

        def read(self, off, n):
            return bytes(bytearray(self.mem.get(off + i, 0xFF) for i in range(n)))

        def program(self, off, data):
            self.programmed.append(off)
            for i, b in enumerate(bytearray(data)):
                # flash only clears bits
                self.mem[off + i] = self.mem.get(off + i, 0xFF) & b

    # three bytes: one to do, one already done, one the chip has moved on from
    chip = Chip({0x10: 0xFF, 0x20: 0x00, 0x30: 0x5A})
    entries = [(0x10, 0xFF, 0x00), (0x20, 0xFF, 0x00), (0x30, 0xFF, 0x00)]
    done, failed, already, first, cycles, stale = mod._program(
        chip, entries, 3, 60.0, mod.time.time())
    check("the byte that needed doing was programmed", done, 1)
    check("the one already done was left", already, 1)
    check("the one that had moved on was refused", stale, 1)
    check("and never written", 0x30 in chip.programmed, False)
    check("nothing is counted as failed", failed, 0)
    check("one write cycle, for one byte", cycles, 1)
    check("and the chip holds what was asked", chip.mem[0x10], 0x00)



def main():
    the_writer_programs_what_it_was_told_to()
    scripts = sorted(f for f in os.listdir(blobs.path("hub")) if f.endswith(".py"))
    print("%d staged scripts" % len(scripts))
    check("the ones the tool stages are all there",
          all(n in scripts for n in ("spi.py", "smm.py", "afu.py", "agent.py",
                                     "board.py", "bootvar.py")), True)
    for name in scripts:
        bad = offenders(blobs.path("hub", name))
        check(name, bad or "clean for 3.5", bad or "clean for 3.5")
        if bad:
            for why in bad[:4]:
                print("        %s" % why)

    # and they must be served as the bytes they are on disk
    for name in ("spi.py", "bootvar.py"):
        on_disk = io.open(blobs.path("hub", name), "rb").read()
        check("%s reads back byte for byte" % name,
              blobs.read("hub", name) == on_disk, True)

    print("")
    if FAILED:
        print("%d FAILED: %s" % (len(FAILED), ", ".join(FAILED)))
        return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
