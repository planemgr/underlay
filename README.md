# underlay

A WireGuard full mesh between nodes on any network: cloud servers with public IPs, VMs behind
NAT, nodes an autoscaler creates later. Nodes find each other through a record on the Mainline
DHT ([pkarr](https://github.com/pubky/pkarr)), so there is no DNS zone, coordination server or
account to set up: a node needs the cluster's join token and nothing else. The kernel does the
WireGuard; `underlay` only decides who peers with whom and at which address.

Linux 5.0 or later only (kernel WireGuard over netlink). Status: draft.

## How it works

Every node runs the same code, and every node holding the join token is trusted, as with a
k3s join token. A node compromised at the OS level has the node's traffic and credentials
anyway; the design doesn't try to defend against token holders.

```
        Mainline DHT: cluster record = a few entry points (encrypted, signed)
               ▲ publish (public nodes)          │ resolve
               │                                 ▼
   ┌────────┐ gossip ┌────────┐  admission (TCP, Noise XKpsk0)  ┌──────────┐
   │ node A │◄──────►│ node B │◄────────────────────────────────│ new node │
   └────────┘  over  └────────┘                                 └──────────┘
        ▲    WireGuard   ▲   push of the new member to everyone
        └────────────────┘
```

- **One secret.** HKDF derives everything from the join token: the ed25519 key that names and
  signs the cluster record, the key that encrypts it, and the admission handshake's pre-shared
  key. The token also carries the mesh's address range, so no two nodes can disagree on it.
- **Joining.** A node asks any member to admit it: one it still knows from before, or an entry
  point from the record. The admission is a Noise `XKpsk0` handshake over TCP: the member's
  static key is its WireGuard key (from the record or the roster), so an impostor can't answer;
  the node's static key is the WireGuard key it registers, so it proves it holds it, and its
  request can't be replayed; the pre-shared key means members only answer token holders. The member adds the node to its
  roster, pushes it to every other member and answers with the node's mesh address. The node
  then pulls the whole roster from it over the tunnel.
- **Gossip.** Every interval each node exchanges rosters with one random peer over the mesh,
  which delivers whatever a push missed, and carries heartbeats and endpoint changes. The mesh
  API is bound to the WireGuard interface, so the caller's mesh address is its identity; calls
  to it are bound there too, and never leave the host outside a tunnel.
- **The roster** is a mergeable set: per name, the identity (key, address, removal) is
  last-writer-wins by the changing node's clock, heartbeats only grow, removals are tombstones.
  Nodes converge without a leader or consensus.
- **Mesh addresses are hashes of node names**, so a name gets the same address after a reboot,
  under a new key, and even after every node lost its state. If two names hash to one address,
  the one that joined first keeps it. The other can't announce a move over the mesh (its peers
  only accept it at the address they know), so it asks to be admitted again, and the member
  that answers moves it to its next hash and pushes that to everyone.
- **No state outside the kernel.** The WireGuard interface outlives the daemon, so a restarted
  daemon adopts its key and gets the roster back from one of its peers; the tunnels don't
  notice. A reboot takes the interface with it: the node rejoins under the same name with a new
  key and gets the same address. A name can change keys at most once per cooldown (a minute), so
  two live nodes accidentally sharing a name trade it slowly and log it, instead of thrashing.
- **The record** lists up to 6 entry points, fewer when their names are long: it is one DHT
  packet of at most 1000 bytes, and each entry point is listed with one public endpoint per
  address family, its first. Joining nodes and readers (the Terraform provider) reach an entry
  point only there, so a node with several public addresses of a family, some of them
  firewalled, should name a reachable one in `UNDERLAY_ADVERTISE`: advertised addresses come
  first. Members still dial each other at all of them. Nodes with a public address add
  themselves while there's room and refresh their entry; stale ones drop out. Stale is by when
  a node saw an entry refreshed, not by the entry's timestamp, so clocks that disagree don't
  push live entry points out. When no member answers a joining node with a public address, it
  starts the cluster itself (seeds it). If two nodes seed at once, each finds the other in the
  record, asks it for admission and the rosters merge. A node with `UNDERLAY_PUBLISH=false` (a Kubernetes worker, say, so only
  control plane nodes are listed) joins through the record but never lists itself or seeds: it
  waits for a node that publishes, and takes its own entry out of the record unless it is the
  last fresh one.
- **Reading without joining.** A token holder that isn't a node (the Terraform provider) asks
  the record's entry points for their roster over the admission handshake, which authenticates
  both sides as for admission but registers nothing: readers don't show up in the roster or
  the record.
- **Expiry.** A node without a heartbeat for a day is removed. Its tombstone keeps its address,
  so it gets the same one back when it returns.

### Which addresses get dialed

Every node reports its interfaces' addresses.

- A node **with a public address** is only ever dialed at public addresses. Its private ones (a
  provider network, a container bridge) are never tried: they may belong to an unrelated host on
  the dialer's own network.
- A node **behind NAT** sends keepalives to every peer, so its NAT mapping stays open and public
  peers never need to dial it. Peers behind NAT too try its private addresses (they may share a
  LAN, like VMs on one libvirt host).
- A peer without a live session is cycled through its addresses; an endpoint WireGuard learned
  from a live session (roaming) is never overwritten.

Two nodes behind different NATs don't connect to each other yet (see below).

## Installing

Every release has static binaries and deb, rpm and apk packages (amd64, arm64), holding the
daemon (`underlayd`) and the [command line](#command-line) (`underlay`). The packages install a
systemd unit (an OpenRC service on Alpine) that reads its settings from
`/etc/underlay/underlay.conf`. The daemon needs Linux 5.0 or later with WireGuard in the kernel
(built in from 5.6, backported to some older ones such as Ubuntu 20.04's 5.4); on older kernels,
such as RHEL 8's 4.18 and Debian 10's 4.19, it exits at startup. The service is not enabled on
install; set the join token, then:

```sh
systemctl enable --now underlay                          # Debian, Ubuntu, Fedora, RHEL, SUSE
rc-update add underlay default && rc-service underlay start   # Alpine
```

On Fedora, RHEL and SUSE, the signed rpm repository keeps underlay up to date:

```sh
dnf config-manager addrepo --from-repofile=https://planemgr.github.io/underlay/rpm/underlay.repo  # dnf5
zypper addrepo https://planemgr.github.io/underlay/rpm/underlay.repo
```

The deb and apk packages aren't signed yet, so Alpine needs `apk add --allow-untrusted`.

### Upgrading from 0.1

Nodes of either version admit each other and exchange rosters, so a cluster can be upgraded one node at a time. Upgrading a package restarts the daemon, which adopts its WireGuard interface as after any restart, so the tunnels stay up.

- The daemon is now `underlayd`, and `underlay` is the [command line](#command-line). The packages' service runs the new name, but a unit or script of your own that runs `underlay` from the tarball must run `underlayd` instead.
- The command line and the [Terraform provider](#terraform-provider) read the roster from the record's entry points, and only entry points running 0.2.0 or later answer: upgrade at least one node that publishes before using them.

## Running

`underlayd` is a daemon without a command line. Everything comes from environment variables
(cloud-init writes them to the systemd unit's `EnvironmentFile`); it needs `CAP_NET_ADMIN`.

| Variable                                               | Default               |                                                                                                             |
| ------------------------------------------------------ | --------------------- | ----------------------------------------------------------------------------------------------------------- |
| `UNDERLAY_JOIN_TOKEN`                                  | required              | `ul2:<32 random bytes, base64>:<mesh CIDR>`                                                                 |
| `UNDERLAY_NAME`                                        | host name             | unique in the cluster, a DNS label                                                                          |
| `UNDERLAY_ADVERTISE`                                   |                       | extra addresses peers can dial (a 1:1 NAT's public IP)                                                      |
| `UNDERLAY_INTERFACE`                                   | `underlay0`           |                                                                                                             |
| `UNDERLAY_LISTEN_PORT`, `_ADMISSION_PORT`, `_API_PORT` | 51820, 51821, 51822   | the same on every node                                                                                      |
| `UNDERLAY_ADMISSION_PER_MINUTE`                        | 30                    | admission connections per source address (IPv6: per /64, and 8 times as many per /48), in bursts of as many |
| `UNDERLAY_DHT_BOOTSTRAP`                               | public Mainline nodes | `host:port,...`, for a private DHT                                                                          |
| `UNDERLAY_PUBLISH`                                     | `true`                | `false`: join, but never list this node in the record or start a cluster                                    |

Generate the token once per cluster, for example in Terraform or OpenTofu next to the nodes, and give it to every node. There's nothing to register or bootstrap: the first node with a public address that finds no cluster record starts the cluster. The [command line](#command-line) and
the [Terraform provider](#terraform-provider) use the same token to read the cluster without
joining it.

```hcl
resource "random_bytes" "underlay" { length = 32 }
locals { underlay_token = "ul2:${random_bytes.underlay.base64}:100.64.0.0/10" }
# each node's /etc/underlay/underlay.conf: UNDERLAY_JOIN_TOKEN=${local.underlay_token}
```

To see what a node is doing, look at the kernel (`wg show underlay0`, `ip addr show underlay0`)
and the daemon's log; to see what the cluster thinks, `underlay roster`.

| Port  | Protocol | Where               | Open to                                                                            |
| ----- | -------- | ------------------- | ---------------------------------------------------------------------------------- |
| 51820 | UDP      | every node          | everyone (WireGuard ignores unauthenticated packets)                               |
| 51821 | TCP      | every node          | everyone (admission and roster reads; token holders only, rate limited per source) |
| 51822 | TCP      | mesh addresses only | nothing outside the mesh                                                           |

The default mesh range is `100.64.0.0/10` (carrier-grade NAT space, as Tailscale uses): it
doesn't overlap k3s (`10.42.0.0/16`, `10.43.0.0/16`) or common provider private networks. A node
whose own network uses that range needs another one.

## Command line

`underlay` reads a cluster from the shell without joining it, the way the
[Terraform provider](#terraform-provider) does: it needs the join token, but not WireGuard, root
or a running daemon, so it works from a laptop as well as from a node. Every release has it for Linux, macOS and Windows (the `underlay-cli-*` archives); on Linux it is also in the daemon's tarball and packages.

```sh
export UNDERLAY_JOIN_TOKEN=ul2:...      # or --join-token-file PATH (- for stdin); never an argument
underlay roster                         # NAME  MESH IP  HEARTBEAT  ADDRESSES
underlay roster --all --json            # removed members too; one JSON object per member
underlay reachable --port 6443 staging-cp-0 staging-cp-1 staging-cp-2
                                        # the first public address of the first that accepts a
                                        # TCP connection on 6443; exits with 1 if none does
ssh "root@$(underlay reachable -p 22 staging-cp-0 staging-cp-1)"
```

`--json` gives the fields of the provider's `members` (below). `--dht-bootstrap` (or
`UNDERLAY_DHT_BOOTSTRAP`) points it at a private DHT, `--timeout` bounds the query and the
probing together (seconds, 30 by default).

## Terraform provider

`terraform-provider-underlay` reads a cluster from Terraform or OpenTofu without joining it,
from anywhere the cluster's public nodes can be reached: say, to find a control plane node to
point the `kubernetes` provider at, or the mesh address a node will get before it exists.

```hcl
terraform {
  required_providers {
    underlay = { source = "planemgr/underlay" }
  }
}

provider "underlay" {
  dht_bootstrap = []                    # optional, like UNDERLAY_DHT_BOOTSTRAP
}

ephemeral "underlay_roster" "mesh" {
  join_token = local.underlay_token     # sensitive
  # Optional: also return the first of these names, in order, with a public address that
  # accepts a TCP connection on probe_port. Only a connect: nothing is assumed about what
  # listens there.
  probe_names = ["staging-cp-0", "staging-cp-1", "staging-cp-2"]
  probe_port  = 6443
  timeout     = "30s"                   # for the query and the probing together
}

ephemeral.underlay_roster.mesh.members["staging-cp-0"]
# {
#   name, mesh_ip, probe, first_seen, generation, removed, heartbeat, endpoints_at,
#   wg_key    = "<base64>",
#   endpoints = ["46.225.52.122:51820", ...],   # as the node reports them
#   addresses = ["46.225.52.122", ...],         # the same, port stripped, public ones first
# }
ephemeral.underlay_roster.mesh.first_reachable                   # "46.225.52.122", or null

provider::underlay::address(cidr, name)   # the mesh address underlay gives name (probe 0)
```

`members` holds every name the cluster knows, removed ones included (`removed = true`); its
timestamps are Unix milliseconds, except `heartbeat` (Unix seconds). The roster is an ephemeral
resource, so it never lands in state or plan files, and it is read again on every plan and
apply; it needs Terraform 1.10 or OpenTofu 1.11. Rosters from every entry point that answers
within a second of the first are merged, so one node with a stale view doesn't decide the
answer.

Every release has the provider for Linux, macOS and Windows as registry-style zips with
GPG-signed checksums. Until it is on a registry, put the zip for your platform, as it is, in
Terraform's local mirror, and `terraform init` finds it there:

```sh
dir=~/.terraform.d/plugins/registry.terraform.io/planemgr/underlay   # OpenTofu: registry.opentofu.org
mkdir -p "$dir" && cp terraform-provider-underlay_0.2.0_linux_amd64.zip "$dir/"
```

## Development

```sh
docker run --rm -v "$PWD":/src -w /src rust:1.97-slim-trixie cargo test
e2e/docker/test.sh   # end to end: 3 public nodes, 2 behind a NAT router, one joining late
```

The workspace has one crate per thing it ships, around the protocol library:

| Crate                                | What                                                                                                          |
| ------------------------------------ | ------------------------------------------------------------------------------------------------------------- |
| `crates/underlay`                    | the protocol library, builds anywhere: token, record, roster, admission, query                                |
| `crates/underlayd`                   | the daemon (Linux only): the node, netlink, WireGuard, the mesh API                                           |
| `crates/underlay-cli`                | the `underlay` command                                                                                        |
| `crates/terraform-provider-underlay` | the provider; it speaks Terraform's plugin protocol (`proto/`, compiled at build time, without protoc) itself |

Dependency versions live in the root `Cargo.toml` (`[workspace.dependencies]`) only. The
provider's registry docs are in `crates/terraform-provider-underlay/registry/`, which every
release copies to
[planemgr/terraform-provider-underlay](https://github.com/planemgr/terraform-provider-underlay),
the repository the registries read; see [RELEASING.md](RELEASING.md).

The end-to-end test runs on a private DHT (`crates/underlay/examples/dht_node.rs`) and covers the full mesh
(including NAT to NAT on a shared LAN), daemon restarts keeping keys and tunnels, reboots with new
keys keeping their addresses, joining while a node is down, the whole cluster rebooting at once,
and Terraform and the CLI reading the roster. It uses kernel WireGuard, so it needs a Docker host whose kernel
has it.

`crates/underlayd/src/net.rs` and `crates/underlayd/src/netlink.rs` (the netlink request loop, from its `netlink-request` crate)
are adapted from innernet (MIT).
