"""`lbc` command line entry point. Subcommands live in lbc.server.cli and lbc.client.cli."""
import argparse
import logging
import sys


def main(argv=None):
    parser = argparse.ArgumentParser(prog="lbc", description="Low Bandwidth Comms")
    parser.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    sub = parser.add_subparsers(dest="command", required=True)

    from lbc.server import cli as server_cli
    from lbc.client import cli as client_cli

    # Each module registers its subcommands and sets `func` via set_defaults.
    server_cli.register(sub)   # server, keygen, invite
    client_cli.register(sub)   # client
    from lbc import probe as probe_cli
    probe_cli.register(sub)    # probe
    p = sub.add_parser("info", help="show version, config directory and voice (codec2) status")
    p.add_argument("--require-codec2", action="store_true",
                   help="exit with status 1 if libcodec2 cannot be loaded")
    p.set_defaults(func=cmd_info)

    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    return args.func(args) or 0


def version() -> str:
    try:
        from importlib.metadata import version as _v
        return _v("lbc")
    except Exception:
        return "unknown"


def cmd_info(args) -> int:
    import platform

    from lbc import codec2, paths

    ok = codec2.available()
    print(f"lbc {version()} on Python {platform.python_version()} ({sys.platform}, "
          f"{platform.machine()}){' [frozen]' if getattr(sys, 'frozen', False) else ''}")
    print(f"config dir: {paths.config_dir()}")
    if ok:
        print(f"codec2:     available ({codec2._lib._name})")
    else:
        print(f"codec2:     NOT available, voice disabled: {codec2.load_error()}")
        print(f"            (set ${codec2.ENV_LIB} to the library's full path)")
    return 1 if args.require_codec2 and not ok else 0


if __name__ == "__main__":
    sys.exit(main())
