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
    apply_parser = commands.add_parser('apply', help='Prepare nodes and activate validated releases')
    apply_parser.add_argument('--admin-public-key', type=Path)
    apply_parser.add_argument('--admin-cidr', action='append', default=[])
    apply_parser.add_argument('--json', action='store_true')
    access = commands.add_parser("access", help="Issue and export saved client access")
    access_commands = access.add_subparsers(dest="access_command", required=True)
    access_issue = access_commands.add_parser("issue", help="Save new access before deployment")
    access_issue.add_argument("--entry", action="append", help="Restrict to this entry; repeat for multiple entries (default: all, including future entries)")
    lab = commands.add_parser("lab", help="Manage project-owned local VMs")
    lab_commands = lab.add_subparsers(dest="lab_command", required=True)
    lab_up = lab_commands.add_parser("up", help="Start the desired Lima nodes and check connectivity")
    lab_up.add_argument("--gateway", default="192.168.108.1/24")
    lab_up.add_argument("--timeout", type=int, default=1800, help="VM startup deadline in seconds, including image download")
    args = parser.parse_args(argv)
    try:
        if args.command == "init":
            network = load_network(args.network)
            StateStore(args.state_dir, network.project_id).initialize()
            print("Initialized state for a new network.")
        elif args.command == "access":
            from vpnctl.access import issue
            network = load_network(args.network)
            issue(StateStore(args.state_dir, network.project_id), network, args.entry)
            print("Saved new access in protected state; activation remains pending.")
        elif args.command == "lab":
            from vpnctl.lima import Lima
            network = load_network(args.network)
            store = StateStore(args.state_dir, network.project_id)
            provider = Lima(store, gateway=args.gateway, timeout=args.timeout)
            nodes = provider.up(network)
            print(f"Verified SSH and lab connectivity for {len(nodes)} nodes.")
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
        elif args.command == 'apply':
            from vpnctl.deployment import apply
            network = load_network(args.network)
            report = apply(network, StateStore(args.state_dir, network.project_id), public_key=args.admin_public_key, admin_cidrs=args.admin_cidr)
            if args.json:
                print(json.dumps(report, indent=2))
            else:
                for node, result in report['nodes'].items():
                    print(f"{node}: {'verified' if result['success'] else result['error']}")
            return 0 if report['success'] else 1
        else:
            parser.print_help()
    except VpnctlError as error:
        print(f"vpnctl: {redact(str(error))}", file=sys.stderr)
        return 1
    except OSError:
        print("vpnctl: local file operation failed", file=sys.stderr)
        return 1
    return 0
