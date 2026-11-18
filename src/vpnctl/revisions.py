from datetime import datetime, timezone
import hashlib
import json

from vpnctl import __version__
from vpnctl.network import Network
from vpnctl.state import StateError, StateStore


def revision(network: Network, state: dict | None = None) -> str:
    payload = {"network": network.canonical(), "cli_version": __version__}
    if state is not None:
        payload['access'] = {credential: {'entries': access.get('entries', 'all')} for credential, access in state['access'].items()}
    try:
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    except (ValueError, TypeError):
        raise StateError("Configuration options must contain finite JSON-compatible values") from None
    return hashlib.sha256(encoded).hexdigest()


def stage_desired(store: StateStore, network: Network, release: str) -> dict:
    state = store.read()
    for node in network.nodes:
        current = state["nodes"].get(node.id)
        if current is not None and current["role"] != node.role:
            raise StateError(f"Node {node.id}: changing the role requires a new ID")
        if current is None:
            current = {
                "role": node.role,
                "applied_release": None,
                "observed_release": None,
                "active_geodata": None,
                "geodata_updated_at": None,
                "geodata_hold": False,
                "checked_at": None,
            }
            state["nodes"][node.id] = current
        current.update(desired_release=release, desired_state=node.desired_state, error=None)
    state["operations"][release] = {
        "status": "pending",
        "nodes": {node.id: "pending" for node in network.nodes},
    }
    store.save(state)
    return state


def record_result(
    store: StateStore,
    node_id: str,
    release: str,
    *,
    observed_release: str | None,
    path_verified: bool,
    error: str | None = None,
    geodata: dict | None = None,
) -> dict:
    state = store.read()
    operation = state["operations"].get(release)
    if operation is None or node_id not in operation["nodes"]:
        raise StateError("Result does not belong to a staged operation")
    node = state["nodes"][node_id]
    if node["desired_release"] != release:
        raise StateError("Result belongs to a superseded desired release")
    success = observed_release == release and path_verified and error is None
    node["observed_release"] = observed_release
    node["checked_at"] = datetime.now(timezone.utc).isoformat()
    node["error"] = None if success else error or "Desired release or path remains unverified"
    if success:
        node["applied_release"] = release
    if geodata is not None:
        node["active_geodata"] = geodata["bundle_id"]
        node["geodata_updated_at"] = geodata["updated_at"]
        node["geodata_hold"] = geodata["hold"]
    operation["nodes"][node_id] = "success" if success else "failed"
    statuses = set(operation["nodes"].values())
    operation["status"] = "success" if statuses == {"success"} else "partial" if "failed" in statuses else "pending"
    store.save(state)
    return state
