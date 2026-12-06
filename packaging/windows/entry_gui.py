"""PyInstaller entry point for LBC.exe (windowed): the Tk control window (lbc.winapp)."""
import sys

if __name__ == "__main__":
    from lbc.winapp import main
    sys.exit(main())
