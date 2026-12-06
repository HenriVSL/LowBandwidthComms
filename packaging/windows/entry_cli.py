"""PyInstaller entry point for lbc-cli.exe (console): the full `lbc` command line."""
import sys


def _safe_streams() -> None:
    # A console with a legacy code page (or output redirected to a file) must not crash
    # on names / text it cannot encode.
    for s in (sys.stdout, sys.stderr):
        if s is not None and hasattr(s, "reconfigure"):
            try:
                s.reconfigure(errors="backslashreplace")
            except (OSError, ValueError):
                pass


if __name__ == "__main__":
    _safe_streams()
    from lbc.cli import main
    sys.exit(main())
