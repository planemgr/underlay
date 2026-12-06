---
page_title: "address function - underlay"
subcategory: ""
description: |-
  The mesh address underlay gives a node name.
---

# function: address

The mesh address underlay gives a node name: the address a node gets unless another name took it
first. A node's address is a hash of its name, so it doesn't change with the node's key or across
reboots, and it is known before the node exists. Names are compared lowercased and trimmed, as
the daemon reads `UNDERLAY_NAME`.

When two names hash to the same address, the one that joined first keeps it and the other moves
on to its next candidate; the roster's `probe` attribute tells which one a member has. This is
rare in a large range like the default `100.64.0.0/10`.

Needs Terraform 1.8 or OpenTofu 1.7.

## Example Usage

```terraform
output "cp0_mesh_ip" {
  value = provider::underlay::address("100.64.0.0/10", "staging-cp-0")
}
```

## Signature

```text
address(cidr string, name string) string
```

## Arguments

1. `cidr` (String) The mesh's address range, as in the join token.
1. `name` (String) The node's name, a DNS label.
