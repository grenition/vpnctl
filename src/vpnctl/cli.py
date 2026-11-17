import argparse
from pathlib import Path
import sys

from vpnctl import __version__
from vpnctl.errors import VpnctlError
from vpnctl.network import load_network
from vpnctl.state import StateStore


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Manage a VPN from local files.")
    parser.add_argument("--version", action="version", version=f"vpnctl {__version__}")
    parser.add_argument("--network", type=Path, default=Path("network.toml"))
    parser.add_argument("--state-dir", type=Path, default=Path(".vpnctl"),
                        help="Secret state directory (default: .vpnctl in the current directory); back it up securely")
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("init", help="Explicitly initialize secret state for a new network")
    args = parser.parse_args(argv)
    try:
        if args.command == "init":
            network = load_network(args.network)
            StateStore(args.state_dir, network.project_id).initialize()
            print("Initialized state for a new network.")
        else:
            parser.print_help()
    except VpnctlError as error:
        print(f"vpnctl: {error}", file=sys.stderr)
        return 1
    except OSError:
        print("vpnctl: local file operation failed", file=sys.stderr)
        return 1
    return 0
