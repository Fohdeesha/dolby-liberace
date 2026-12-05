"""One entry point for both faces of the tool.

No arguments at all opens the window, which is what double-clicking the
executable does. Anything else is the command line. `gui` forces the window.

Nothing but flags - `dolby-liberator --yes --debug` - means the same as
`unlock` with those flags, because the window's one button finds a unit and
unlocks it, and somebody reaching for the command line version of that button
should not have to find out what it is called first.
"""
import sys

# the ones that mean something before any command is chosen
GLOBAL_FLAGS = ("-h", "--help", "--version")


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        from .engine import state
        state.sweep_unpacked()
    except Exception:
        pass        # tidying, and nothing here depends on it
    if not argv or argv[0] == "gui":
        try:
            from .ui.gui import main as gui_main
            return gui_main()
        except ImportError as e:
            print("the window cannot open: this build has no tkinter (%s)." % e)
        except Exception as e:
            # Running it over ssh with no display is the ordinary way to meet
            # this, and a Python traceback is not an answer to it.
            print("the window cannot open: %s" % e)
            print("if there is no display here, the command line does the same job.")
        print("try: dolby-liberator --help")
        return 2
    if argv[0].startswith("-") and argv[0] not in GLOBAL_FLAGS:
        argv.insert(0, "unlock")
    from .ui.cliapp import main as cli_main
    return cli_main(argv)


if __name__ == "__main__":
    sys.exit(main())
