from vpnctl.adapters import Registry
from vpnctl.xray import XrayAdapter

registry = Registry()
registry.register(XrayAdapter())
