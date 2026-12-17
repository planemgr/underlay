---
page_title: "underlay_roster Ephemeral Resource - underlay"
subcategory: ""
description: |-
  The cluster's roster, read from its members without joining the cluster.
---

# underlay_roster (Ephemeral Resource)

The cluster's roster, read from its members without joining the cluster.

The provider finds the cluster's entry points in its record on the DHT and asks them for the
roster over the admission handshake, which answers holders of the join token only. Nothing is
written: no member is added, and the cluster record is left as it is. Rosters from every entry
point that answers within a second of the first are merged, so one node with a stale view doesn't
decide the answer. Only entry points running underlay 0.2.0 or later answer: older nodes drop the request, so at least one listed node must run 0.2.0 or later.

Being ephemeral, the roster is read again on every plan and apply and is never stored in state
or plan files. It needs Terraform 1.10 or OpenTofu 1.11.

## Example Usage

```terraform
ephemeral "underlay_roster" "mesh" {
  join_token = var.underlay_token

  # Optional: also return the first of these names, in order, with a public address that
  # accepts a TCP connection on probe_port
  probe_names = ["staging-cp-0", "staging-cp-1", "staging-cp-2"]
  probe_port  = 6443
  timeout     = "30s"
}

locals {
  live_nodes = [for name, m in ephemeral.underlay_roster.mesh.members : name if !m.removed]
  api_server = ephemeral.underlay_roster.mesh.first_reachable # "46.225.52.122", or null
  cp0_mesh   = ephemeral.underlay_roster.mesh.members["staging-cp-0"].mesh_ip
}
```

## Schema

### Required

- `join_token` (String, Sensitive) The cluster's join token, as the daemon's
  `UNDERLAY_JOIN_TOKEN`: `ul2:<32 random bytes, base64>:<mesh CIDR>`.

### Optional

- `probe_names` (List of String) Node names to probe, in order: `first_reachable` is the first
  public address of the first of them that accepts a TCP connection on `probe_port`. Only a
  connection is made; nothing is assumed about what listens there.
- `probe_port` (Number) The TCP port to probe, required with `probe_names`.
- `timeout` (String) How long reading the roster and probing may take together, like `"30s"`
  (the default), `"2m"` or `"1m30s"`, at most a day. The units are Go's: `ns`, `us` (or `µs`),
  `ms`, `s`, `m` and `h`.

### Read-Only

- `members` (Map of Object) Every member by name, removed ones included. See
  [below for nested schema](#nestedatt--members).
- `first_reachable` (String) The address found by probing `probe_names`, or null if none
  answered (or none were given).

<a id="nestedatt--members"></a>
### Nested Schema for `members`

- `name` (String) The node's name, a DNS label.
- `mesh_ip` (String) The node's address in the mesh.
- `probe` (Number) Which candidate address of the name `mesh_ip` is: 0 unless another name took
  the first one, in which case it differs from the [`address`](../functions/address.md) function.
- `wg_key` (String) The node's WireGuard public key, base64.
- `endpoints` (List of String) The node's own interface addresses with its WireGuard port, as it
  reports them.
- `addresses` (List of String) The same without ports, each once, public ones first.
- `removed` (Bool) Whether the node was removed. Removed members stay in the roster for a while,
  so that their name keeps its address.
- `heartbeat` (Number) Unix seconds of the node's last heartbeat.
- `first_seen` (Number) Unix milliseconds the name first joined.
- `generation` (Number) Unix milliseconds of the member's last change of identity (join, new key,
  new address, removal).
- `endpoints_at` (Number) Unix milliseconds of the node's last report of its endpoints.
