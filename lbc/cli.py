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

    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    return args.func(args) or 0


if __name__ == "__main__":
    sys.exit(main())
