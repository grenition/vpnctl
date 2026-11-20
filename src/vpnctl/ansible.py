from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import re
import shlex
import sys
import tempfile

import ansible_runner

from vpnctl.resources import MODULES, galaxy_directory
from vpnctl.errors import VpnctlError
from vpnctl.network import Network, SSH
from vpnctl.state import atomic_json, check_private, private_directory


class DeploymentError(VpnctlError):
    pass


def pinned_options(ssh):
    if not ssh.known_hosts_file:
        raise DeploymentError("A known-hosts file is required for SSH")
    return ["-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=2", "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={ssh.known_hosts_file}",
            "-o", "GlobalKnownHostsFile=/dev/null", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes"]


def connection_options(ssh, network, users):
    options = pinned_options(ssh)
    if ssh.via:
        jump = next(node.ssh for node in network.nodes if node.id == ssh.via).local_paths()
        user = users.get(ssh.via) or jump.user
        command = ["ssh", *pinned_options(jump), "-o", "ForwardAgent=no", "-o", "ConnectTimeout=10", "-p", str(jump.port)]
        if jump.identity_file:
            command.extend(["-i", jump.identity_file])
        destination = f"[{ssh.host}]" if ":" in ssh.host else ssh.host
        command.extend(["-W", f"{destination}:{ssh.port}", "--", f"{user}@{jump.host}"])
        options.extend(["-o", "ProxyCommand=" + shlex.join(command).replace("%", "%%")])
    return options


def inventory(network: Network, lima_ssh: dict[str, SSH] | None = None, *, users=None, only=None) -> dict:
    hosts = {}
    groups = {"entry": {"hosts": {}}, "exit": {"hosts": {}}}
    for node in network.nodes:
        if (node.desired_state == "absent" and only is None) or (only is not None and node.id != only):
            continue
        ssh = (lima_ssh or {}).get(node.id) if node.provider == "lima" else node.ssh
        if ssh is None or not ssh.known_hosts_file:
            raise DeploymentError(f"Node {node.id}: verified SSH parameters and known-hosts file are required")
        ssh = ssh.local_paths()
        options = connection_options(ssh, network, users or {})
        hosts[node.id] = {
            "ansible_host": ssh.host, "ansible_user": (users or {}).get(node.id) or ssh.user, "ansible_port": ssh.port,
            "ansible_connection": "ssh", "ansible_ssh_common_args": shlex.join(options),
            "ansible_python_interpreter": "/usr/bin/python3",
            "vpnctl_role": node.role,
        }
        if ssh.identity_file:
            hosts[node.id]["ansible_ssh_private_key_file"] = ssh.identity_file
        groups[node.role]["hosts"][node.id] = {}
    return {"all": {"hosts": hosts, "children": groups}}


@dataclass
class NodeResult:
    status: str = "not-run"
    ok: int = 0
    changed: int = 0
    failures: int = 0
    unreachable: int = 0
    skipped: int = 0
    failed_action: str | None = None
    activation: dict | None = None


@dataclass
class RunResult:
    status: str
    returncode: int
    nodes: dict[str, NodeResult]


def run_playbook(
    playbook: Path,
    generated_inventory: dict,
    variables: dict,
    state_dir: Path,
    *,
    timeout: int = 600,
) -> RunResult:
    check_private(state_dir, directory=True)
    hosts = generated_inventory["all"]["hosts"]
    results = {name: NodeResult() for name in hosts}

    def event_handler(event: dict) -> bool:
        data = event.get('event_data', {})
        host = data.get('host')
        if host in results and data.get('task', '').endswith(('Activate validated release under node lock', 'Activate validated publication under node lock',
                                                          'Resume geodata under node lock')):
            try:
                result = json.loads(data.get('res', {}).get('stdout', ''))
                safe = {key: result[key] for key in ('success', 'changed', 'rollback_succeeded', 'geodata_hold') if type(result.get(key)) is bool}
                for key in ('release_id', 'bundle_id'):
                    if isinstance(result.get(key), str) and re.fullmatch(r'[0-9a-f]{64}', result[key]):
                        safe[key] = result[key]
                if result.get('bundle_id') is None:
                    safe['bundle_id'] = None
                if isinstance(result.get('geodata_updated_at'), str) and re.fullmatch(r'[0-9T:+.Z-]{1,40}', result['geodata_updated_at']):
                    safe['geodata_updated_at'] = result['geodata_updated_at']
                results[host].activation = safe
            except (ValueError, TypeError, AttributeError):
                pass
        if event.get("event") in ("runner_on_failed", "runner_on_unreachable"):
            data = event.get("event_data", {})
            host = data.get("host")
            action = data.get("task_action", "")
            if host in results:
                results[host].failed_action = action if isinstance(action, str) and re.fullmatch(r"[a-z_][a-z0-9_.]{0,127}", action) else "unknown"
        if event.get("event") == "playbook_on_stats":
            data = event.get("event_data", {})
            for name, result in results.items():
                for key, source in (("ok", "ok"), ("changed", "changed"), ("failures", "failures"), ("unreachable", "dark"), ("skipped", "skipped")):
                    value = data.get(source, {}).get(name, 0)
                    setattr(result, key, value if type(value) is int else 0)
                if result.unreachable:
                    result.status = "unreachable"
                elif result.failures:
                    result.status = "failed"
                elif result.ok or result.skipped:
                    result.status = "success"
                    result.failed_action = None
        return False

    runs = state_dir / "runs"
    private_directory(runs)
    previous_umask = os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory(prefix="run-", dir=runs) as directory, tempfile.TemporaryDirectory(prefix="vpnssh-", dir="/tmp") as sockets:
            root = Path(directory)
            private_directory(root / "env")
            atomic_json(root / "inventory.json", generated_inventory)
            atomic_json(root / "env" / "extravars", {"vpnctl_module_source": str(MODULES), **variables})
            config = root / "ansible.cfg"
            config.write_text("[defaults]\nno_log = True\ndisplay_args_to_stdout = False\n[diff]\nalways = False\n")
            environment = {
                "PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ.get('PATH', '')}",
                "ANSIBLE_CONFIG": str(config.resolve()),
                "ANSIBLE_SSH_CONTROL_PATH_DIR": sockets,
                "ANSIBLE_ROLES_PATH": os.pathsep.join((str(playbook.resolve().parent / "roles"), str(galaxy_directory() / "roles"))),
                "ANSIBLE_COLLECTIONS_PATH": str(galaxy_directory() / "collections"),
                "ANSIBLE_CALLBACK_PLUGINS": str(Path(__file__).parent / "callback_plugins"),
                "ANSIBLE_STDOUT_CALLBACK": "vpnctl_quiet",
                "ANSIBLE_CALLBACKS_ENABLED": "vpnctl_quiet",
                "ANSIBLE_NO_LOG": "True", "ANSIBLE_DIFF_ALWAYS": "False",
                "ANSIBLE_DEBUG": "False", "ANSIBLE_LOG_PATH": os.devnull,
                "ANSIBLE_DISPLAY_ARGS_TO_STDOUT": "False",
                "ANSIBLE_HOST_KEY_CHECKING": "True", "ANSIBLE_RETRY_FILES_ENABLED": "False",
                "ANSIBLE_CACHE_PLUGIN": "memory",
                "ANSIBLE_LOCAL_TEMP": str((root / "tmp").resolve()),
            }
            try:
                execution = ansible_runner.interface.init_runner(
                    private_data_dir=str(root.resolve()),
                    project_dir=str(playbook.resolve().parent), playbook=playbook.name,
                    inventory=str((root / "inventory.json").resolve()),
                    envvars=environment, event_handler=event_handler,
                    quiet=True, verbosity=0, suppress_env_files=True,
                    settings={"suppress_output_file": True, "suppress_ansible_output": True, "job_timeout": timeout},
                )
                execution.runner_mode = 'subprocess'
                execution.config.subprocess_timeout = timeout
                execution.run()
                result = RunResult(str(execution.status), execution.rc if execution.rc is not None else 1, results)
            except Exception:
                raise DeploymentError("Ansible execution failed before returning node results") from None
        atomic_json(runs / "last-result.json", asdict(result))
        return result
    finally:
        os.umask(previous_umask)
