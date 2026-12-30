import argparse
import json
from pathlib import Path
import sys
import subprocess

from vpnctl import __version__
from vpnctl.diagnostics import redact
from vpnctl.errors import VpnctlError
from vpnctl.network import load_network
from vpnctl.state import StateStore, read_private_json


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Manage a VPN from local files.")
    parser.add_argument("--version", action="version", version=f"vpnctl {__version__}")
    parser.add_argument("--network", type=Path, default=Path("network.toml"), help="Network configuration file (default: %(default)s)")
    parser.add_argument("--state-dir", type=Path, default=None,
                        help="Keys and deployment state (default: .vpnctl beside the network file). Keep an encrypted backup.")
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("init", help="Create local state for a new network")
    plan_parser = commands.add_parser("plan", help="Compare the configuration with saved state offline")
    plan_parser.add_argument("--json", action="store_true", help="Return a machine-readable plan")
    proxy = commands.add_parser('proxy', help='Run a local SOCKS5 proxy in the foreground')
    proxy.add_argument('--port', type=int, default=10809, help='Local SOCKS5 port (default: %(default)s)')
    proxy.add_argument('--access-index', type=int, help='Number shown by access list')
    check_parser = commands.add_parser('check', help='Check SSH, service status and configured routes')
    check_parser.add_argument('--timeout', type=int, default=45, help='Timeout per node in seconds (default: %(default)s)')
    check_parser.add_argument('--json', action='store_true', help='Print the report as JSON')
    apply_parser = commands.add_parser('apply', help='Configure servers, check routes and publish subscriptions')
    apply_parser.add_argument('--admin-public-key', type=Path, help='SSH public key file for vpnadmin')
    apply_parser.add_argument('--grace-seconds', type=int, default=86400, help='Seconds to keep a draining node available (default: %(default)s)')
    apply_parser.add_argument('--admin-cidr', action='append', default=[], help='Allow SSH from this network. Repeat for multiple networks.')
    apply_parser.add_argument('--nodes-only', action='store_true', help='Skip automatic setup of local tools, SSH preflight and subscription publication')
    apply_parser.add_argument('--json', action='store_true', help='Print the report as JSON')
    rollback_parser = commands.add_parser('rollback', help='Restore a verified saved deployment and its publication')
    rollback_parser.add_argument('revision', help='Saved configuration revision to restore')
    rollback_parser.add_argument('--json', action='store_true', help='Print the report as JSON')
    geodata = commands.add_parser('geodata', help='Manage geodata updates on servers')
    geodata_commands = geodata.add_subparsers(dest='geodata_command', required=True)
    geodata_resume = geodata_commands.add_parser('resume', help='Resume geodata updates after a rollback')
    geodata_resume.add_argument('--node', action='append', help='Resume updates on this node. Repeat to select more nodes (default: all active nodes).')
    geodata_resume.add_argument('--json', action='store_true', help='Print the report as JSON')
    access = commands.add_parser("access", help="Manage client access and subscription links")
    access_commands = access.add_subparsers(dest="access_command", required=True)
    access_issue = access_commands.add_parser("issue", help="Save credentials. Run vpnctl apply to activate them.")
    access_issue.add_argument("--entry", action="append", help="Limit access to this entry. Repeat to select more entries (default: all current and future entries).")
    access_url = access_commands.add_parser('url', help='Print a private subscription link for import into Happ')
    access_url.add_argument('--access-index', type=int, help='Number shown by access list')
    access_commands.add_parser('list', help='List saved access status without credentials')
    access_export = access_commands.add_parser('export', help='Save a full Xray profile and HTTP headers or a diagnostic VLESS link')
    access_export.add_argument('--access-index', type=int, help='Number shown by access list. Omit if there is only one entry in the list.')
    access_export.add_argument('--output-dir', type=Path, help='Owner-only export directory (default: state directory/profiles)')
    access_export.add_argument('--format', choices=['xray-json', 'vless-uri'], default='xray-json',
                               help='Use vless-uri with --connection for diagnostics (default: %(default)s)')
    access_export.add_argument('--connection', help='Entry listener ID for diagnostic VLESS URI export')
    access_export.add_argument('--socks-port', type=int, default=10808, help='SOCKS5 port in the Xray profile (default: %(default)s)')
    access_export.add_argument('--json', action='store_true', help='Print the report as JSON')
    access_publish = access_commands.add_parser('publish', help='Publish or restore subscriptions over SSH')
    publication_selection = access_publish.add_mutually_exclusive_group()
    publication_selection.add_argument('--access-index', type=int, help='Number shown by access list')
    publication_selection.add_argument('--release', help='Restore a saved publication after its entry releases have been restored')
    access_publish.add_argument('--client-format', choices=['happ', 'json'], help='Native Happ with server-side routing, or full Xray JSON')
    access_publish.add_argument('--socks-port', type=int, default=10808, help='SOCKS5 port in the Xray profile (default: %(default)s)')
    access_publish.add_argument('--json', action='store_true', help='Print the report as JSON')
    lab = commands.add_parser("lab", help="Manage project-owned local VMs")
    lab_commands = lab.add_subparsers(dest="lab_command", required=True)
    lab_up = lab_commands.add_parser("up", help="Start the configured Lima VMs and check connectivity")
    lab_up.add_argument("--gateway", default="192.168.108.1/24", help="Lab gateway and prefix (default: %(default)s)")
    lab_up.add_argument("--timeout", type=int, default=1800, help="Seconds to start each VM, including image download (default: %(default)s)")
    lab_commands.add_parser("down", help="Stop only the VMs recorded for this project")
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    try:
        network = load_network(args.network)
        if args.state_dir is None:
            args.state_dir = args.network.parent / ".vpnctl"
            marker = Path(".vpnctl/initialized.json")
            if (not args.state_dir.exists() and marker.is_file()
                    and read_private_json(marker).get("project_id") == network.project_id):
                raise VpnctlError(
                    'The working directory has state for the same project ID. '
                    'Use --state-dir to select the state directory for this network.'
                )
        store = StateStore(args.state_dir.expanduser().resolve(), network.project_id)
        if args.command == "init":
            store.initialize()
            print("Initialized state for a new network.")
        elif args.command == 'geodata':
            from vpnctl.geodata_operations import resume
            report = resume(network, store, nodes=args.node)
            if args.json:
                print(json.dumps(report, indent=2))
            else:
                for node, result in report['nodes'].items():
                    print(f"{node}: {'geodata hold released' if result['success'] else result['error']}")
            return 0 if report['success'] else 1
        elif args.command == 'proxy':
            from vpnctl.profiles import export
            from vpnctl.resources import ensure_engine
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
            if args.access_command == 'issue':
                issue(store, network, args.entry)
                print("Saved new access. Run vpnctl apply to activate it.")
            elif args.access_command == 'url':
                from vpnctl.publication import subscription_url
                print(subscription_url(store.read(), args.access_index))
            elif args.access_command == 'list':
                from vpnctl.profiles import access_list
                for index, (_, item) in enumerate(access_list(store.read()), 1):
                    print(f"{index}: {item.get('status', 'pending')}; created={item.get('created_at', 'unknown')}; entries={item.get('entries', 'all')}")
            elif args.access_command == 'publish':
                from vpnctl.publication import publish, restore
                if args.release is not None:
                    report = restore(network, store, args.release)
                else:
                    report = publish(network, store, access_index=args.access_index, socks_port=args.socks_port, client_format=args.client_format)
                if args.json:
                    print(json.dumps(redact(report), indent=2))
                elif args.release is not None:
                    print(f"Restored and verified publication {report['release_id']}")
                else:
                    print(f"Published and verified profile. Subscription URL file: {redact(report['url_file'])}")
            else:
                from vpnctl.profiles import export
                report = export(network, store, access_index=args.access_index, output=args.output_dir, format=args.format,
                                connection_id=args.connection, socks_port=args.socks_port)
                if args.json:
                    print(json.dumps(redact(report), indent=2))
                else:
                    print(f"Exported protected files: {redact(report['directory'])}")
                    if report['full_policy']:
                        print('Serve the profile with the HTTP headers in headers.json. Test the import in your Happ build.')
                    else:
                        print('This diagnostic URI omits the full routing, DNS and failover policy.')
        elif args.command == "lab":
            from vpnctl.lima import Lima
            if args.lab_command == "down":
                nodes = Lima(store).down()
                print(f"Lab down. Checked {len(nodes)} project VMs.")
                return 0
            provider = Lima(store, gateway=args.gateway, timeout=args.timeout)
            nodes = provider.up(network)
            print(f"Verified SSH and lab connectivity for {len(nodes)} nodes.")
        elif args.command == 'check':
            from vpnctl.check import check, format_check
            report = check(network, store, timeout=args.timeout)
            print(json.dumps(report, indent=2) if args.json else format_check(report))
            return 0 if report['success'] else 1
        elif args.command == "plan":
            from vpnctl.planner import plan
            report = plan(network, store.read())
            if args.json:
                print(json.dumps(report, indent=2))
            else:
                print(f"Project {report['project_id']}: desired release {report['desired_release']}")
                for node in report["nodes"]:
                    print(f"{node['node']} ({node['role']}): {node['action']}; applied={node.get('applied_release') or 'unconfirmed'}")
                    if node['action'] == 'inspect':
                        print("  This node is missing from the configuration. Check whether its services are still running.")
                    if node.get("error"):
                        print(f"  Last error: {node['error']}")
        elif args.command == 'apply':
            from vpnctl.deployment import apply
            if not args.nodes_only and network.nodes and all(n.provider == 'ssh' for n in network.nodes):
                from vpnctl.provision import provision as apply
            report = apply(network, store, public_key=args.admin_public_key, admin_cidrs=args.admin_cidr, grace_seconds=args.grace_seconds)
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
            report = rollback(network, store, args.revision)
            if args.json:
                print(json.dumps(report, indent=2))
            else:
                status = 'restored and verified'
                if report.get('phase') == 'preflight':
                    print('Rollback preflight failed. No nodes changed.')
                    status = 'reachable'
                for node, result in report['nodes'].items():
                    print(f"{node}: {status if result['success'] else result['error']}")
                if report.get('publication', {}).get('success') is False:
                    print(report['publication']['error'])
            return 0 if report['success'] else 1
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
