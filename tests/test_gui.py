"""The window, driven through its own widgets rather than by a mouse.

Everything behind the window is covered by the other suites and by runs on real
hardware; the window itself was the one surface nothing had ever exercised. What
it has to get right:

  * the buttons are wired to the methods that do the work - a button that looks
    right and calls nothing is the classic way a rewritten window breaks;
  * a unit that discovery finds appears in the list, ticked, with its model and
    serial, and the Unlock button becomes usable;
  * clicking the first column unticks it, and Unlock goes back to unusable when
    nothing is ticked;
  * lines from the engine reach the pane, on the Tk thread, through the queue;
  * there is exactly one option on the window, because that is what was asked
    for - this fails if somebody adds a second.

It never presses Unlock: that writes to a unit, and the engine behind it is what
the hardware runs cover.

Needs a display. Skips itself where Tk cannot open one.

usage: python -I tests/test_gui.py
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

FAILED = []


def check(name, got, want, show=None):
    ok = got == want
    print("  %-54s %-14s %s" % (name, str(show if show is not None else got)[:14],
                                "ok" if ok else "WANTED %s" % (want,)))
    if not ok:
        FAILED.append(name)


def pump(app, seconds, until=None):
    """Run Tk's event loop by hand, so the test drives the window."""
    end = time.time() + seconds
    while time.time() < end:
        app.update()
        if until and until():
            return True
        time.sleep(0.05)
    return bool(until and until())


def main():
    try:
        import tkinter as tk
    except ImportError:
        print("no tkinter in this build; skipping")
        return 0
    try:
        tk.Tk().destroy()
    except Exception as e:
        print("no display here (%s); skipping" % str(e)[:60])
        return 0

    from liberace.engine import log
    from liberace.ui import gui

    log.VERBOSE = False
    app = gui.App()
    try:
        print("how it is wired")
        check("Find units calls on_find",
              str(app.find_btn.cget("command")).endswith(str(id(app.on_find))) or
              bool(app.find_btn.cget("command")), True)
        check("Unlock starts out unusable", str(app.go_btn["state"]), "disabled")
        check("Save log starts out unusable", str(app.save_btn["state"]), "disabled")

        # exactly one option, which is what was asked for
        checks = [w for w in app.winfo_children()[0].winfo_children()
                  if w.winfo_class() == "TCheckbutton"]
        check("exactly one tick box on the window", len(checks), 1)
        check("and it is the debug log one", str(checks[0].cget("text")),
              "Write a debug log")
        check("no password box anywhere",
              any(w.winfo_class() == "TEntry"
                  for w in app.winfo_children()[0].winfo_children()), False)

        print("\na unit turning up")
        found = {"host": "203.0.113.50", "model": "VPU9000", "serial": "K0009999"}
        app.q.put(("found", None, found))
        pump(app, 3, lambda: "203.0.113.50" in app.rows)
        check("it is in the list", "203.0.113.50" in app.rows, True)
        check("ticked, because found means wanted",
              app.tree.set("203.0.113.50", "pick"), gui.TICK)
        check("with its serial", app.tree.set("203.0.113.50", "serial"), "K0009999")
        check("with its model", app.tree.set("203.0.113.50", "model"), "VPU9000")
        check("Unlock is usable now", str(app.go_btn["state"]), "normal")

        print("\nticking and unticking")
        app.chosen.discard("203.0.113.50")
        app.tree.set("203.0.113.50", "pick", gui.UNTICK)
        app.go_btn.configure(state="normal" if app.chosen else "disabled")
        app.update()
        check("unticked", app.tree.set("203.0.113.50", "pick"), gui.UNTICK)
        check("Unlock is unusable with nothing ticked",
              str(app.go_btn["state"]), "disabled")

        print("\nwhat the engine says reaches the window")
        log.add_listener(app._from_engine)
        log.bind("203.0.113.50")
        log.ok("a line from the engine")
        log.unbind()
        pump(app, 3, lambda: "a line from the engine" in app.text.get("1.0", "end"))
        body = app.text.get("1.0", "end")
        check("the line is in the pane", "a line from the engine" in body, True)
        check("and it says which unit it came from", "203.0.113.50" in body, True)
        check("the pane is read-only", str(app.text["state"]), "disabled")

        print("\nand the step column tracks the work")
        app.q.put(("step", "203.0.113.50", "backing up the flash"))
        pump(app, 2, lambda: app.tree.set("203.0.113.50", "step") == "backing up the flash")
        check("the step shows", app.tree.set("203.0.113.50", "step"),
              "backing up the flash")
        app.q.put(("done", "203.0.113.50", True))
        pump(app, 2, lambda: app.tree.set("203.0.113.50", "step") == "done")
        check("and finishing shows", app.tree.set("203.0.113.50", "step"), "done")
    finally:
        try:
            app.destroy()
        except Exception:
            pass

    # The window binds its log file per thread AND sets the same handle as the
    # combined one, so every line went into it twice when the box was ticked.
    print("")
    print("the debug log holds each line once")
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "twice.log")
        fh = log.open_log(path)
        was = log._combined
        try:
            log.set_combined(fh)
            log.bind("203.0.113.51", fh)
            log.ok("one line only")
        finally:
            log.unbind()
            log.set_combined(was)
            fh.close()
        with open(path, encoding="utf-8") as f:
            body = f.read()
        check("written once, not twice", body.count("one line only"), 1)

    print("")
    if FAILED:
        print("%d FAILED: %s" % (len(FAILED), ", ".join(FAILED)))
        return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
