# vpnctl

`vpnctl` sets up a personal VPN on two servers. Put their addresses in a TOML file, run `vpnctl apply`, and import the subscription URL into Happ.

Your device connects to the **entry server**. By default, Russian destinations see the entry's IP and other public IPv4 destinations see the **exit server's** IP. Choose the locations according to the addresses you want sites to see. If the exit goes offline, connections that require it fail.

[Changes and upgrade instructions](CHANGELOG.md)

## Requirements

- **Two Ubuntu 24.04 servers** with a public IPv4 address each. Use dedicated servers. Setup creates an administrator, changes SSH access rules and configures the firewall.
- **SSH access to both servers** as `root` or a user with passwordless `sudo`. After setup the CLI uses key authentication as `vpnadmin` and restricts SSH to management addresses. Keep access to the provider's recovery console in case your IP changes.
- **A management computer** with OpenSSH (`ssh`, `ssh-keygen`, `ssh-copy-id`) and `uv`. Automatic tool installation supports x86-64 and ARM64 Linux and Apple Silicon macOS. Happ can run on a separate device. [Install uv](https://docs.astral.sh/uv/getting-started/installation/)

If the provider also filters incoming traffic, allow the following TCP ports. SSH uses port 22 by default.

| Server | Incoming connections |
| --- | --- |
| Entry | SSH from your management computer, port 80 for certificate issuance and renewal, ports 443 and 8443 for VPN traffic and subscriptions |
| Exit | SSH and port 443 from the entry server's IP |

## 1. Install the CLI

Download a wheel from [GitHub Releases](https://github.com/grenition/self-managed-vpn/releases) when available. From a directory containing just the downloaded vpnctl wheel, run the command below in a shell that expands wildcards. You can also substitute the exact filename.

```sh
uv tool install --python 3.13 ./vpnctl-*.whl
```

**From source:** clone the repository, open its directory and run the following command.

```sh
uv tool install --python 3.13 .
```

`uv` installs Python and the dependencies into an isolated environment. Check the installation with `vpnctl --version`. If your shell cannot find the command, run `uv tool update-shell` and open a new terminal. [How uv installs tools](https://docs.astral.sh/uv/guides/tools/)

## 2. Set the server addresses

Create a directory for your network. Save the following as **`network.toml`**, replacing the example addresses with your servers' public IPv4 addresses.

```toml
[entry]
address = "192.0.2.10"

[exit]
address = "198.51.100.20"
```

On the first run, the CLI offers to create `~/.ssh/vpn` if the key does not exist. If your provider already installed a public key, add this optional section and point it at the matching key on your computer.

```toml
[ssh]
user = "ubuntu"
identity_file = "~/.ssh/my-vpn-key"
```

These SSH settings apply to both servers. Defaults are `root`, port `22` and `~/.ssh/vpn.known_hosts` for host verification. For a passphrase-protected key, run `ssh-add` with the key path first.

## 3. Start the VPN

From the directory containing `network.toml`, run the following command.

```sh
vpnctl apply
```

On first connection, compare each server's SSH host key fingerprint with the one in the provider console. Enter your server password at the SSH prompt if it is needed to install the public key.

The CLI installs the services, obtains an HTTPS certificate, checks both routes and publishes the subscription. The default setup uses `sslip.io` for the hostname and Let’s Encrypt for the certificate. The management computer and both servers need internet access during initial setup.

## 4. Connect with Happ

```sh
vpnctl access url
```

Copy the HTTPS URL. In Happ, import the subscription from the clipboard, select its profile and connect. Anyone with this link can use your VPN.

Run `vpnctl check` to verify the servers. On the entry, `russian: passed` and `foreign: passed` confirm the expected egress IPs. From a connected device, open a foreign IP-check service and verify that it shows the exit server's address.

## After setup

| Task | Instructions |
| --- | --- |
| Apply changes or retry setup | Run `vpnctl apply` from the same directory. Existing links stay valid. |
| Issue a separate link | Run `vpnctl access issue`, then `vpnctl apply`. Find the index with `vpnctl access list` and run, for example, `vpnctl access url --access-index 2`. |
| Refresh a device profile | Refresh the subscription in Happ and reconnect. |
| Diagnose a failure | Run `vpnctl check --json` for SSH, VPN service and per-route results. |

To upgrade an existing WebSocket entry, install the updated CLI and run `vpnctl apply` from the network directory. It republishes the subscription and increases Nginx's connection capacity. Existing links stay valid. Applying a new CLI version can briefly interrupt the tunnel when Xray activates its release.

Keep an encrypted backup of **`network.toml` and the entire adjacent `.vpnctl/` directory**. They hold VPN keys, issued access and recovery state. Back up the SSH key and known-hosts file separately. When moving to another management computer, restore these files before running `apply`.

Use the full configuration format for custom routing, multiple entries or your own domain. [Full TOML example](lab/routed.example.toml) and [architecture and routing](docs/architecture.md)
