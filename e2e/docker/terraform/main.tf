# Run by test.sh against the compose cluster: reads the roster through the provider and checks
# it against what the test knows, in preconditions (ephemeral values can't be outputs).
terraform {
  required_providers {
    underlay = { source = "planemgr/underlay" }
  }
}

variable "join_token" {
  type      = string
  sensitive = true
  ephemeral = true
}

variable "nodes" {
  description = "The names of the nodes that are up"
  type        = list(string)
}

provider "underlay" {
  dht_bootstrap = ["198.51.100.2:6881"]
}

ephemeral "underlay_roster" "mesh" {
  join_token = var.join_token
  # absent isn't a member and nat0 has no public address: pub0 is the first that can answer,
  # and its admission port does
  probe_names = ["absent", "nat0", "pub0", "pub1"]
  probe_port  = 51821
  timeout     = "30s"
}

locals {
  members = ephemeral.underlay_roster.mesh.members
  live    = sort([for name, m in local.members : name if !m.removed])
}

resource "terraform_data" "roster" {
  lifecycle {
    precondition {
      condition     = local.live == sort(var.nodes)
      error_message = "The roster's live members aren't the nodes that are up."
    }
    precondition {
      condition = alltrue([
        for name, m in local.members : m.mesh_ip == provider::underlay::address("100.64.0.0/10", name) if m.probe == 0
      ])
      error_message = "A mesh address isn't the one address() gives."
    }
    precondition {
      condition     = ephemeral.underlay_roster.mesh.first_reachable == "198.51.100.10"
      error_message = "first_reachable isn't pub0's address."
    }
    precondition {
      condition = (
        local.members["pub0"].addresses[0] == "198.51.100.10" &&
        local.members["pub0"].endpoints[0] == "198.51.100.10:51820" &&
        local.members["nat0"].addresses == tolist(["192.168.50.10"]) &&
        length(local.members["pub0"].wg_key) == 44
      )
      error_message = "A member's endpoints or addresses aren't what the node has."
    }
  }
}
