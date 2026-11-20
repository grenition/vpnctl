import argparse
import json
from pathlib import Path
import sys
import subprocess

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
    parser.add_argument("--state-dir", type=Path, default=None,
                        help="Secret state directory (default: .vpnctl beside the network file); back it up securely")
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("init", help="Explicitly initialize secret state for a new network")
    plan_parser = commands.add_parser("plan", help="Show changes without modifying state or nodes")
    plan_parser.add_argument("--json", action="store_true", help="Return a machine-readable plan")
    proxy = commands.add_parser('proxy', help='Run the verified client locally as a foreground SOCKS5 proxy')
    proxy.add_argument('--port', type=int, default=10809)
    proxy.add_argument('--access-index', type=int)
    check_parser = commands.add_parser('check', help='Inspect running nodes and probe their configured end-to-end paths')
    check_parser.add_argument('--timeout', type=int, default=45, help='Per-node inspection deadline in seconds')
    check_parser.add_argument('--json', action='store_true')
    apply_parser = commands.add_parser('apply', help='Prepare nodes and activate validated releases')
    apply_parser.add_argument('--admin-public-key', type=Path)
    apply_parser.add_argument('--grace-seconds', type=int, default=86400, help='Time to preserve a newly draining node')
    apply_parser.add_argument('--admin-cidr', action='append', default=[])
    apply_parser.add_argument('--nodes-only', action='store_true', help='Only deploy node configuration')
    apply_parser.add_argument('--json', action='store_true')
    rollback_parser = commands.add_parser('rollback', help='Restore a verified saved deployment and its publication')
    rollback_parser.add_argument('revision')
    rollback_parser.add_argument('--json', action='store_true')
    geodata = commands.add_parser('geodata', help='Control autonomous node geodata updates')
    geodata_commands = geodata.add_subparsers(dest='geodata_command', required=True)
    geodata_resume = geodata_commands.add_parser('resume', help='Explicitly release geodata holds after rollback')
    geodata_resume.add_argument('--node', action='append', help='Resume this node; repeat for multiple nodes (default: all active nodes)')
    geodata_resume.add_argument('--json', action='store_true')
    access = commands.add_parser("access", help="Issue and export saved client access")
    access_commands = access.add_subparsers(dest="access_command", required=True)
    access_issue = access_commands.add_parser("issue", help="Save new access before deployment")
    access_issue.add_argument("--entry", action="append", help="Restrict to this entry; repeat for multiple entries (default: all, including future entries)")
    access_url = access_commands.add_parser('url', help='Print a private subscription link for import into Happ')
    access_url.add_argument('--access-index', type=int, help='Number shown by access list')
    access_commands.add_parser('list', help='List saved access status without credentials')
    access_export = access_commands.add_parser('export', help='Export a protected full JSON profile and Happ HTTP metadata')
    access_export.add_argument('--access-index', type=int, help='Number shown by access list; optional for a single saved access')
    access_export.add_argument('--output-dir', type=Path, help='Owner-only export directory (default: state directory/profiles)')
    access_export.add_argument('--format', choices=['xray-json', 'vless-uri'], default='xray-json')
    access_export.add_argument('--connection', help='Entry listener ID for diagnostic VLESS URI export')
    access_export.add_argument('--socks-port', type=int, default=10808)
    access_export.add_argument('--json', action='store_true')
    access_publish = access_commands.add_parser('publish', help='Publish a complete profile and its HTTP metadata over SSH')
    publication_selection = access_publish.add_mutually_exclusive_group()
    publication_selection.add_argument('--access-index', type=int)
    publication_selection.add_argument('--release', help='Restore a saved publication after its entry releases have been restored')
    access_publish.add_argument('--client-format', choices=['happ', 'json'], help='Native Happ with server-side routing, or full Xray JSON')
    access_publish.add_argument('--socks-port', type=int, default=10808)
    access_publish.add_argument('--json', action='store_true')
    lab = commands.add_parser("lab", help="Manage project-owned local VMs")
    lab_commands = lab.add_subparsers(dest="lab_command", required=True)
    lab_up = lab_commands.add_parser("up", help="Start the desired Lima nodes and check connectivity")
    lab_up.add_argument("--gateway", default="192.168.108.1/24")
    lab_up.add_argument("--timeout", type=int, default=1800, help="VM startup deadline in seconds, including image download")
    lab_commands.add_parser("down", help="Stop only the VMs recorded for this project")
    args = parser.parse_args(argv)
    try:
        if args.state_dir is None:
            args.state_dir = args.network.parent / ".vpnctl"
            previous = Path(".vpnctl")
            if not args.state_dir.exists() and (previous / "initialized.json").is_file():
                from vpnctl.state import read_private_json
                if read_private_json(previous / "initialized.json").get("project_id") == load_network(args.network).project_id:
                    args.state_dir = previous
        args.state_dir = args.state_dir.expanduser().resolve()
        if args.command == "init":
            network = load_network(args.network)
            StateStore(args.state_dir, network.project_id).initialize()
            print("Initialized state for a new network.")
        elif args.command == 'geodata':
            from vpnctl.geodata_operations import resume
            network = load_network(args.network)
            report = resume(network, StateStore(args.state_dir, network.project_id), nodes=args.node)
            if args.json:
                print(json.dumps(report, indent=2))
            else:
                for node, result in report['nodes'].items():
                    print(f"{node}: {'geodata hold released' if result['success'] else result['error']}")
            return 0 if report['success'] else 1
        elif args.command == 'proxy':
            from vpnctl.profiles import export
            from vpnctl.resources import ensure_engine
            network = load_network(args.network)
            store = StateStore(args.state_dir, network.project_id)
            store.read()
            engine = ensure_engine(store.directory)
            profile = export(network, store, access_index=args.access_index, socks_port=args.port, engine=engine)
            config = Path(profile['directory']) / 'config.json'
            print(f'SOCKS5 on 127.0.0.1:{args.port}', file=sys.stderr, flush=True)
            try:
                return subprocess.call([str(engine), 'run', '-config', str(config)])
            except KeyboardInterrupt:
                return 130
        elif args.command == "access":
            from vpnctl.access import issue
            network = load_network(args.network)
            store = StateStore(args.state_dir, network.project_id)
            if args.access_command == 'issue':
                issue(store, network, args.entry)
                print("Saved new access in protected state; activation remains pending.")
            elif args.access_command == 'url':
                from vpnctl.publication import subscription_url
                print(subscription_url(store.read(), args.access_index))
            elif args.access_command == 'list':
                from vpnctl.profiles import access_list
                for index, (_, item) in enumerate(access_list(store.read()), 1):
                    print(f"{index}: {item.get('status', 'pending')}; created={item.get('created_at', 'unknown')}; entries={item.get('entries', 'all')}")
            elif args.access_command == 'publish':
                from vpnctl.publication import publish, restore
                report = restore(network, store, args.release) if args.release else publish(network, store, access_index=args.access_index, socks_port=args.socks_port, client_format=args.client_format)
                if args.json:
                    print(json.dumps(redact(report), indent=2))
                else:
                    if args.release:
                        print(f"Restored and verified publication {report['release_id']}")
                    else:
                        print(f"Published and verified profile; protected subscription URL: {redact(report['url_file'])}")
            else:
                from vpnctl.profiles import export
                report = export(network, store, access_index=args.access_index, output=args.output_dir, format=args.format,
                                connection_id=args.connection, socks_port=args.socks_port)
                if args.json:
                    print(json.dumps(redact(report), indent=2))
                else:
                    print(f"Exported protected files: {redact(report['directory'])}")
                    if report['full_policy']:
                        print('Happ automatic delivery requires the accompanying HTTP headers; this client build remains unverified.')
                    else:
                        print('Diagnostic URI only: it does not include the full routing, DNS or failover policy.')
        elif args.command == "lab":
            from vpnctl.lima import Lima
            network = load_network(args.network)
            store = StateStore(args.state_dir, network.project_id)
            if args.lab_command == "down":
                nodes = Lima(store).down()
                print(f"Lab down: {len(nodes)} project VM records reconciled.")
                return 0
            provider = Lima(store, gateway=args.gateway, timeout=args.timeout)
            nodes = provider.up(network)
            print(f"Verified SSH and lab connectivity for {len(nodes)} nodes.")
        elif args.command == 'check':
            from vpnctl.check import check, format_check
            network = load_network(args.network)
            report = check(network, StateStore(args.state_dir, network.project_id), timeout=args.timeout)
            print(json.dumps(report, indent=2) if args.json else format_check(report))
            return 0 if report['success'] else 1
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
            if not args.nodes_only and network.nodes and all(n.provider == 'ssh' for n in network.nodes):
                from vpnctl.provision import provision as apply
            report = apply(network, StateStore(args.state_dir, network.project_id), public_key=args.admin_public_key, admin_cidrs=args.admin_cidr, grace_seconds=args.grace_seconds)
            if args.json:
                print(json.dumps(report, indent=2))
            else:
                for node, result in report['nodes'].items():
                    status = result.get('state', 'verified') if result['success'] else result['error']
                    print(f"{node}: {status}")
                    if result.get('state') == 'draining':
                        print(f"  Grace deadline (Unix time): {result['grace_deadline']:.0f}")
                for path in report.get('subscriptions', []):
                    print(f'Subscription URL file: {path}')
                if report.get('subscriptions'):
                    print('Use vpnctl access url to display your link (select --access-index for multiple links).')
            return 0 if report['success'] else 1
        elif args.command == 'rollback':
            from vpnctl.rollback import rollback
            network = load_network(args.network)
            report = rollback(network, StateStore(args.state_dir, network.project_id), args.revision)
            if args.json:
                print(json.dumps(report, indent=2))
            else:
                for node, result in report['nodes'].items():
                    print(f"{node}: {'restored and verified' if result['success'] else result['error']}")
                if report.get('publication', {}).get('success') is False:
                    print(report['publication']['error'])
            return 0 if report['success'] else 1
        else:
            parser.print_help()
    except VpnctlError as error:
        print(f"vpnctl: {redact(str(error))}", file=sys.stderr)
        return 1
    except subprocess.SubprocessError as error:
        print(f'vpnctl: external command failed ({type(error).__name__})', file=sys.stderr)
        return 1
    except OSError:
        print("vpnctl: local file operation failed", file=sys.stderr)
        return 1
    return 0
