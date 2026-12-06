---
page_title: "Provider: underlay"
description: |-
  Reads underlay clusters (WireGuard meshes found through the Mainline DHT) without joining them.
---

# underlay Provider

[underlay](https://github.com/planemgr/underlay) builds a WireGuard mesh between nodes on any
network, found through the Mainline DHT. This provider reads a cluster from Terraform or OpenTofu
without joining it, from anywhere the cluster's public nodes can be reached: say, to find a
control plane node to point the `kubernetes` provider at, or the mesh address a node will get
before it exists.

It holds no state of its own: the roster is an
[ephemeral resource](ephemeral-resources/roster.md), so it never lands in state or plan files,
and the [`address`](functions/address.md) function is computed locally. (The join token is in
state if it comes from a resource such as `random_bytes`, as in the example; pass it in an
ephemeral variable to keep it out.)

The ephemeral resource needs Terraform 1.10 or OpenTofu 1.11; the function needs Terraform 1.8
or OpenTofu 1.7.

## Example Usage

```terraform
terraform {
  required_providers {
    underlay = { source = "planemgr/underlay" }
  }
}

provider "underlay" {}

resource "random_bytes" "underlay" { length = 32 }

locals {
  underlay_token = "ul2:${random_bytes.underlay.base64}:100.64.0.0/10"
}

ephemeral "underlay_roster" "mesh" {
  join_token  = local.underlay_token
  probe_names = ["staging-cp-0", "staging-cp-1", "staging-cp-2"]
  probe_port  = 6443
}

provider "kubernetes" {
  host = "https://${ephemeral.underlay_roster.mesh.first_reachable}:6443"
  # ...
}
```

## Schema

### Optional

- `dht_bootstrap` (List of String) DHT nodes to bootstrap from, as `host:port`, like the daemon's
  `UNDERLAY_DHT_BOOTSTRAP`. The public Mainline DHT when unset; set it only for a private DHT
  (tests).
