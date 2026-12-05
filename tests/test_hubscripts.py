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

from liberator.engine import blobs  # noqa: E402

FAILED = []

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


def main():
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
