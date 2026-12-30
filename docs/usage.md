# Usage Guide — `ospf-rust`

## Building

```bash
cargo build --release --bins
# Binaries:
#   target/release/ospfd
#   target/release/ospfctl
```

---

## Required Privileges

Because `ospfd` opens raw IPv4/IPv6 protocol-89 sockets and programs Linux kernel routes via Netlink:
- `CAP_NET_RAW` — send/receive IP protocol 89 (`OSPF`) packets.
- `CAP_NET_ADMIN` — install/remove routes in the Linux FIB (`RTPROT_OSPF = 188`).
- `CAP_SYS_ADMIN` — only required if passing `--netns` so `ospfd` can call `setns(CLONE_NEWNET)` itself (alternatively launch via `ip netns exec <ns> ospfd ...`).

---

## Running `ospfd`

```bash
ospfd \
  --config /path/to/ospf.yaml \
  --control-socket /run/ospf/router1.sock \
  --netns router1 \
  --log-format text
```

### CLI Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-c, --config <PATH>` | *(required)* | Path to YAML or JSON config file. |
| `--control-socket <PATH>` | `/run/ospfd.sock` | Unix domain socket path for `ospfctl`. |
| `--netns <NAME_OR_PATH>` | *(none)* | Enter a named namespace (`/var/run/netns/<name>`) or explicit path (`/proc/<pid>/ns/net`) before starting Tokio. |
| `--log-format <text\|json>` | `text` | Structured log format (`RUST_LOG=debug` controls verbosity). |

---

## End-to-End 2-Node Linux Netns Example

Create two namespaces connected by a `veth` pair:

```bash
# 1. Create namespaces and veth link
sudo ip netns add r1
sudo ip netns add r2
sudo ip link add veth-r1 type veth peer name veth-r2
sudo ip link set veth-r1 netns r1
sudo ip link set veth-r2 netns r2

# 2. Configure loopbacks, link IPs, and IP forwarding
sudo ip -n r1 addr add 10.255.0.1/32 dev lo
sudo ip -n r1 link set lo up
sudo ip -n r1 addr add 10.0.12.1/30 dev veth-r1
sudo ip -n r1 link set veth-r1 up
sudo ip netns exec r1 sysctl -qw net.ipv4.ip_forward=1

sudo ip -n r2 addr add 10.255.0.2/32 dev lo
sudo ip -n r2 link set lo up
sudo ip -n r2 addr add 10.0.12.2/30 dev veth-r2
sudo ip -n r2 link set veth-r2 up
sudo ip netns exec r2 sysctl -qw net.ipv4.ip_forward=1

# 3. Start one ospfd per namespace
sudo ./target/release/ospfd --netns r1 --config r1.yaml --control-socket /tmp/ospf-r1.sock &
sudo ./target/release/ospfd --netns r2 --config r2.yaml --control-socket /tmp/ospf-r2.sock &

# 4. Inspect adjacencies, LSDB, and kernel routes
./target/release/ospfctl --socket /tmp/ospf-r1.sock neighbors --json
./target/release/ospfctl --socket /tmp/ospf-r1.sock routes --json
sudo ip -n r1 route show proto 188
sudo ip netns exec r1 ping -c 2 10.255.0.2
```

---

## Control CLI (`ospfctl`)

```bash
ospfctl --socket /run/ospf/r1.sock health --json
ospfctl --socket /run/ospf/r1.sock neighbors --json
ospfctl --socket /run/ospf/r1.sock lsdb --json
ospfctl --socket /run/ospf/r1.sock routes --json
ospfctl --socket /run/ospf/r1.sock snapshot --json
ospfctl --socket /run/ospf/r1.sock reload
```

## Live Configuration Reload

Edit the YAML/JSON config file on disk, then either:
- Run `ospfctl --socket /run/ospf/r1.sock reload`, or
- Send `SIGHUP` to `ospfd` (`kill -HUP <pid>`).

`ospfd` re-validates the file, re-discovers kernel interfaces, updates interface metrics/timers, re-originates self-LSAs, and runs incremental SPF without tearing down unaffected `Full` adjacencies.

## Graceful Shutdown

Sending `SIGTERM` or `SIGINT` causes `ospfd` to withdraw all kernel routes it installed (`RTPROT_OSPF = 188`), remove its control socket, and exit cleanly.

### Control access

Use a control directory owned by root or the daemon account without group
or other write permission. The socket uses mode 0600. The daemon checks
Linux peer credentials and permits requests only from root or its own UID.

The control service admits 32 concurrent clients. Each exchange has a
five-second deadline, requests are limited to 4096 bytes including the
newline and the CLI accepts responses up to 16 MiB. A failed parse,
discovery or socket bind during reload keeps the previous configuration.

### Process privileges

After network setup the routing thread clears inheritable capabilities,
sets no-new-privileges, disables process dumps and retains at most
`CAP_NET_ADMIN` for routes and XFRM and `CAP_NET_RAW` for interface changes.
Use `--run-as 1001:1001` to clear supplementary groups and switch to a
dedicated numeric UID and GID. Without this option the launch UID remains.
Grant the service account read access to configuration and write access to
the private control and epoch directories.

The daemon installs a Linux seccomp allowlist before serving clients. Setup
fails if the kernel cannot install it. The policy permits network operations,
control I/O, configuration reads and sequence-file updates. It excludes
program execution, process creation and namespace changes.

### Resource limits

Each interface admits a burst of 256 packets and refills at 1,000 packets
per second across both families. Each protocol engine admits up to 1,024
neighbors and stops accepting new remote LSA keys at 16,384 database
entries. Existing keys may still refresh or flush. The SPF scheduler
coalesces events and spaces runs at least 50 ms apart. Plan capacity below
these limits because dropped packets and advertisements can delay convergence.

### Interface monitoring

The daemon subscribes to rtnetlink link and IPv4/IPv6 address notifications
before discovery. It coalesces changes on the routing tick and reconciles
every 30 seconds. Kernel changes use the active configuration. Only SIGHUP
and the reload command read new configuration from disk.

### Isolated Linux transport checks

Build with `cargo build --bins`, then run `bash tests/netns.sh esp`,
`bash tests/netns.sh at` and `bash tests/netns.sh clear-peer`. These checks
require user and network namespaces, iproute2, OpenSSL and kernel ESP support.
Each runs two local daemons with disposable veth interfaces. The first two
verify dual-stack routes, an address addition and link withdrawal. The last
checks that the ESP policy rejects a cleartext IPv6 peer while IPv4 converges.
Production ESP security associations must be provisioned externally.

### Planned graceful restart

Enable `restart_helper_secs` on participating peers. Start the restarting
daemon with `--restart-grace 20` to request 20 seconds of assistance
(1–120 seconds). Configure a supervisor to start the same daemon again
immediately after a successful exit. Send SIGUSR2 to the running daemon for
a planned restart. SIGTERM and SIGINT still withdraw routes.

The daemon sends link-local grace requests to Full peers. It retries missing
acknowledgments once per second and stays online if any are missing after
three seconds or the grace period expires. Acknowledgment confirms receipt.
Configure helper mode separately on every neighbor. After all acknowledgments,
the daemon checks its installed route priorities, writes a private checkpoint
next to the control socket with a `.restart` suffix and exits with routes in
place. The checkpoint
contains local LSAs, adjacencies, election state, authentication counters
and the forwarding table. Keep the same configuration, router ID, control
socket, Linux boot and network namespace across the restart.

The next instance consumes the checkpoint, rebuilds remote databases and
reconciles forwarding when all previous neighbors return to Full or the
grace period expires. A link or configuration change ends recovery early.
If the supervisor never starts a replacement process, the retained kernel
routes can persist beyond the helper deadline. An unexpected process crash
does not initiate graceful restart.

Run `bash tests/netns.sh restart` after building both binaries to exercise a
process restart longer than the configured dead interval. Run
`bash tests/netns.sh no-helper` to check cancellation on missing acknowledgments.
