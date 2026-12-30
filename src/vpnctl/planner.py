from vpnctl.adapters import Registry
from vpnctl.builtin_adapters import registry
from vpnctl.diagnostics import SECRET_KEY, redact, secret_values
from vpnctl.network import Network
from vpnctl.retirement import check_omitted_nodes
from vpnctl.revisions import revision
from vpnctl.state import StateError


def plan(network: Network, state: dict, adapters: Registry = registry) -> dict:
    if state["project_id"] != network.project_id:
        raise StateError("State belongs to a different project")
    unconfirmed = check_omitted_nodes(network, state)
    adapters.validate(network)
    desired = revision(network.serving(), state)
    changes = []
    for node in sorted(network.nodes, key=lambda node: (node.role != "exit", node.id)):
        current = state["nodes"].get(node.id, {})
        if current and current["role"] != node.role:
            raise StateError(f"Node {node.id}: changing the role requires a new ID")
        if node.desired_state != "active":
            action = "drain" if node.desired_state == "draining" else "retire-after-dependencies"
        elif not current:
            action = "prepare"
        elif current.get("applied_release") == desired and current.get("error") is None:
            action = "verify"
        else:
            action = "update"
        changes.append({
            "node": node.id, "role": node.role, "action": action,
            "desired_release": desired,
            "applied_release": current.get("applied_release"),
            "active_geodata": current.get("active_geodata"),
            "error": current.get("error"),
        })
    for node_id, current in sorted(unconfirmed.items()):
        changes.append({"node": node_id, "role": current["role"], "action": "inspect",
                        "applied_release": None, "error": current.get("error")})
    secrets = secret_values(state["service_secrets"]) | set(state["access"])
    for access in state["access"].values():
        for key, value in access.items():
            if SECRET_KEY.search(key):
                secrets.update(secret_values(value))
    return redact({"project_id": network.project_id, "desired_release": desired, "nodes": changes}, secrets)
