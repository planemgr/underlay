# terraform-provider-underlay

The Terraform and OpenTofu provider for [underlay](https://github.com/planemgr/underlay), a
WireGuard mesh between nodes on any network, found through the Mainline DHT. It reads a cluster's
roster without joining it.

**This repository only publishes releases.** The provider is built, tested and released from
[planemgr/underlay](https://github.com/planemgr/underlay) (`crates/terraform-provider-underlay`),
in version lockstep with the daemon and the CLI: every underlay release is mirrored here at the
same tag, with these docs as of that tag. Don't change anything here by hand, as the next release
overwrites it: open issues and pull requests on
[planemgr/underlay](https://github.com/planemgr/underlay).

```hcl
terraform {
  required_providers {
    underlay = { source = "planemgr/underlay" }
  }
}
```

See [the documentation](docs/index.md).

## License

Apache-2.0, see [LICENSE](LICENSE).
