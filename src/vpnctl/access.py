from datetime import datetime, timezone
import uuid

from vpnctl.network import Network
from vpnctl.state import StateError, StateStore


def issue(store: StateStore, network: Network, entries: list[str] | None = None, *, if_empty=False) -> str:
    if network.project_id != store.project_id:
        raise StateError("State belongs to a different project")
    allowed = {node.id for node in network.nodes if node.role == "entry" and node.desired_state == "active"}
    if entries is not None and (not entries or set(entries) - allowed):
        raise StateError("Access scope must reference active entry nodes")
    with store.lock():
        state = store.read()
        if if_empty and state['access']:
            return next(iter(state['access']))
        credential = str(uuid.uuid4())
        while credential in state["access"]:
            credential = str(uuid.uuid4())
        state["access"][credential] = {
            "entries": sorted(set(entries)) if entries is not None else "all",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "status": "pending",
        }
        store.save(state)
    return credential


def record_activation(store: StateStore, network: Network, config_revision: str, *, credentials=None) -> dict:
    state = store.read()
    entries = {node.id for node in network.nodes if node.role == 'entry' and node.desired_state == 'active'}
    listeners = {connection.node for connection in network.connections if connection.kind == 'client'}
    for credential, access in state['access'].items():
        expected = entries if access.get('entries', 'all') == 'all' else set(access['entries']) & entries
        confirmed = {node for node in expected & listeners
                     if state['nodes'].get(node, {}).get('applied_release') == config_revision and not state['nodes'][node].get('error')}
        if credentials is not None and credential not in credentials:
            confirmed = set()
        access['activated_entries'] = sorted(confirmed)
        access['status'] = 'active' if expected and confirmed == expected else 'pending'
        access['config_revision'] = config_revision if access['status'] == 'active' else None
    store.save(state)
    return state
