from ansible.plugins.callback import CallbackBase


DOCUMENTATION = """
name: vpnctl_quiet
type: stdout
short_description: Keep Runner events without formatting task results
description: Suppress textual task diagnostics, which can expose no_log failures.
extends_documentation_fragment:
  - default_callback
"""


class CallbackModule(CallbackBase):
    CALLBACK_VERSION = 2.0
    CALLBACK_TYPE = "stdout"
    CALLBACK_NAME = "vpnctl_quiet"
