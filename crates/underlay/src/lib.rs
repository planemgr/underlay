//! underlay: a WireGuard mesh between nodes on any network, found through the Mainline DHT.
//!
//! This is the protocol, which builds anywhere: the join token, the cluster record, the roster,
//! admission and the roster query. The daemon (`underlayd`, Linux only) runs it against the
//! kernel; the CLI and the Terraform provider use it to read the cluster without joining it.
//! See README.md for the design.

pub mod admission;
pub mod endpoints;
pub mod proto;
pub mod query;
pub mod record;
pub mod roster;
pub mod token;
pub mod util;
