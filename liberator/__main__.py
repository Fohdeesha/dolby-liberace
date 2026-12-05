"""One entry point for both faces of the tool.

No arguments at all opens the window, which is what double-clicking the
executable does. Anything else is the command line. `gui` forces the window.
"""
import sys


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
    from .ui.cliapp import main as cli_main
    return cli_main(argv)


if __name__ == "__main__":
    sys.exit(main())
