from datetime import datetime, timezone
import uuid

from vpnctl.network import Network
from vpnctl.state import StateError, StateStore


def issue(store: StateStore, network: Network, entries: list[str] | None = None) -> str:
    if network.project_id != store.project_id:
        raise StateError("State belongs to a different project")
    allowed = {node.id for node in network.nodes if node.role == "entry" and node.desired_state == "active"}
    if entries is not None and (not entries or set(entries) - allowed):
        raise StateError("Access scope must reference active entry nodes")
    with store.lock():
        state = store.read()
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
