import argparse
import json
from pathlib import Path
import sys

from vpnctl import __version__
from vpnctl.diagnostics import redact
from vpnctl.errors import VpnctlError
from vpnctl.network import load_network
from vpnctl.planner import plan
from vpnctl.state import StateStore


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Manage a VPN from local files.")
    parser.add_argument("--version", action="version", version=f"vpnctl {__version__}")
    parser.add_argument("--network", type=Path, default=Path("network.toml"))
    parser.add_argument("--state-dir", type=Path, default=Path(".vpnctl"),
                        help="Secret state directory (default: .vpnctl in the current directory); back it up securely")
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("init", help="Explicitly initialize secret state for a new network")
    plan_parser = commands.add_parser("plan", help="Show changes without modifying state or nodes")
    plan_parser.add_argument("--json", action="store_true", help="Return a machine-readable plan")
    args = parser.parse_args(argv)
    try:
        if args.command == "init":
            network = load_network(args.network)
            StateStore(args.state_dir, network.project_id).initialize()
            print("Initialized state for a new network.")
        elif args.command == "plan":
            network = load_network(args.network)
            report = plan(network, StateStore(args.state_dir, network.project_id).read())
            if args.json:
                print(json.dumps(report, indent=2))
            else:
                print(f"Project {report['project_id']}: desired release {report['desired_release']}")
                for node in report["nodes"]:
                    print(f"{node['node']} ({node['role']}): {node['action']}; applied={node.get('applied_release') or 'unconfirmed'}")
                    if node.get("error"):
                        print(f"  Last error: {node['error']}")
        else:
            parser.print_help()
    except VpnctlError as error:
        print(f"vpnctl: {redact(str(error))}", file=sys.stderr)
        return 1
    except OSError:
        print("vpnctl: local file operation failed", file=sys.stderr)
        return 1
    return 0
