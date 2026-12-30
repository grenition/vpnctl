# vpnctl

`vpnctl` sets up a personal VPN on two servers. Put their addresses in a TOML file, run `vpnctl apply`, and import the subscription URL into Happ.

Your device connects to the entry server. By default, sites on the Russian domain or IP lists see the entry's IP. Other public IPv4 destinations see the exit server's IP. Choose the server locations accordingly. If the exit goes offline, connections that require it fail.

For an existing installation, see [upgrades and backups](#upgrades-and-backups) and the [changelog](CHANGELOG.md).

## Requirements

- Two dedicated Ubuntu 24.04 servers (x86-64 or ARM64), each with a public IPv4 address. Setup creates an administrator, changes SSH access rules and configures the firewall.
- SSH access as `root` or an administrator. The initial account must be able to run `sudo -n true` on both servers. The CLI reaches the exit through the entry. After setup, it uses an SSH key to log in as `vpnadmin` and restricts SSH to management addresses. Keep access to the provider's recovery console in case your IP changes.
- A management computer with OpenSSH (`ssh`, `ssh-keygen`, `ssh-copy-id`) and `uv`. The CLI downloads Xray automatically on x86-64 and ARM64 Linux and Apple Silicon macOS. Happ can run on a separate device. [Install uv](https://docs.astral.sh/uv/getting-started/installation/)

If the provider filters incoming traffic, allow these TCP connections. SSH uses port 22 by default.

| Server | Incoming connections |
| --- | --- |
| Entry | SSH from your management computer, port 80 for certificate validation, port 443 for VLESS with REALITY, port 8443 for HTTPS subscriptions and the default Happ profile's WebSocket connection |
| Exit | SSH and port 443 from the entry server's IP |

## 1. Install the CLI

Download a wheel from [GitHub Releases](https://github.com/grenition/vpnctl/releases). Run the command from a directory containing one vpnctl wheel, or replace the wildcard with the wheel's path.

```sh
uv tool install --python 3.13 ./vpnctl-*.whl
```

To install from source, clone the repository and run this command from its directory.

```sh
uv tool install --python 3.13 .
```

`uv` installs Python and the dependencies into an isolated environment. Check the installation with `vpnctl --version`. If your shell cannot find the command, run `uv tool update-shell` and open a new terminal. [How uv installs tools](https://docs.astral.sh/uv/guides/tools/)

## 2. Set the server addresses

Create a directory for your network. Save this example as `network.toml` and replace the addresses with your servers' public IPv4 addresses.

```toml
[entry]
address = "192.0.2.10"

[exit]
address = "198.51.100.20"
```

If you run `apply` interactively and `~/.ssh/vpn` is missing, the CLI can generate it. If your provider already installed a public key, add this optional section with the login user and matching private key.

```toml
[ssh]
user = "ubuntu"
identity_file = "~/.ssh/my-vpn-key"
```

These SSH settings apply to both servers. The defaults are user `root`, port `22` and `~/.ssh/vpn.known_hosts` for host verification. Keep the matching `.pub` file beside the private key. For a passphrase-protected key, load the private key into your SSH agent with `ssh-add` before running `apply`.

## 3. Start the VPN

Run `apply` from the directory containing `network.toml`.

```sh
vpnctl apply
```

On first connection, compare each server's SSH host key fingerprint with the one in the provider console. Enter your server password at the SSH prompt if it is needed to install the public key.

The CLI installs the services, checks both routes, obtains an HTTPS certificate and publishes the subscription. The default setup uses `sslip.io` for the hostname and Let's Encrypt for the certificate. The management computer and both servers need internet access during initial setup.

## 4. Connect with Happ

```sh
vpnctl access url
```

Copy the HTTPS URL. In Happ, import the subscription from the clipboard, select its profile and connect. Anyone with this link can use your VPN.

Run `vpnctl check` to verify the servers. On the entry, `russian: passed` and `foreign: passed` confirm the expected egress IPs for the configured probes. On the connected device, open a foreign IPv4 check service and confirm that it shows the exit server's address.

## After setup

| Task | Instructions |
| --- | --- |
| Preview changes | Run `vpnctl plan` to compare the configuration with saved state offline. |
| Apply changes or retry setup | Run `vpnctl apply` from the same directory. Keep the existing state and subscription hostname to preserve links. |
| Issue a separate link | Run `vpnctl access issue`, then `vpnctl apply`. Find the index with `vpnctl access list` and run, for example, `vpnctl access url --access-index 2`. |
| Refresh a device profile | Refresh the subscription in Happ and reconnect. |
| Diagnose a failure | Run `vpnctl check --json` for SSH, VPN service and per-route results. See [checks and rollback](docs/operations.md#checking-and-rolling-back-a-deployment). |

Custom routing, multiple entries and a custom subscription domain use the full TOML format. The [full example](lab/routed.example.toml) uses local Lima VMs and test endpoints. For hosted servers, supply SSH nodes, route checks and, if publishing over HTTPS, the hostname and certificate paths. See [architecture and routing](docs/architecture.md).

## Upgrades and backups

Before upgrading, locate the state directory you used for the last deployment. Keep an encrypted backup of `network.toml` and the entire state directory, including VPN keys, issued access and saved releases. Back up the SSH key pair and known-hosts file separately.

Reinstall from the new wheel or updated checkout with `--force` added to the install command. Check `vpnctl --version`, then preview the upgrade using your existing state.

- If `.vpnctl/` is beside `network.toml`, run `vpnctl plan` from that directory.
- If you kept `.vpnctl/` in the working directory and the configuration elsewhere, stay in the original working directory. For example, run `vpnctl --network other/network.toml --state-dir .vpnctl plan`. Keep both options before each subsequent command.

The CLI now stops if the selected file has no adjacent `.vpnctl/` and the working directory holds state for the same project ID. The two-address format uses `entry-exit` by default, so unrelated networks can share that ID. Selecting the correct directory with `--state-dir` requires no migration or restart.

Confirm that the plan shows your deployed nodes and releases before running `vpnctl apply`, then `vpnctl check`. Version 0.1.2 republishes WebSocket subscriptions with higher Nginx connection limits. A service reload or restart can briefly interrupt active connections.

### Moving to another management computer

If your public IP will change, allow the new address in the provider firewall and run `vpnctl apply --admin-cidr 192.0.2.30/32` from the old computer while it still has SSH access. Substitute the new public IPv4 address. Repeat `--admin-cidr` for any other management networks you need to keep. If you have already lost SSH access, use the provider's recovery console.

Restore the latest state, configuration and SSH files with owner-only permissions. If the OS or CPU architecture changed, move the cached `tools/xray` binary out of the restored state directory. On supported platforms, the next `vpnctl apply` downloads the matching binary.
