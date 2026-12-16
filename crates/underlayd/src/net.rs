//! Interface addresses, link state and local address discovery over rtnetlink.
//!
//! Adapted from innernet's `shared/src/netlink.rs` (MIT, Copyright (c) 2021 tonari株式会社, 一般社団法人tonari), using
//! the same netlink crates and request loop (`netlink.rs`) as the WireGuard side in `wg.rs`.

use std::ffi::c_char;
use std::fmt;
use std::io;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::str::FromStr;

use ipnet::IpNet;
use netlink_packet_core::{
    NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_EXCL, NLM_F_REPLACE, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload,
};
use netlink_packet_route::address::{self, AddressHeader, AddressMessage};
use netlink_packet_route::link::{self, InfoKind, LinkFlags, LinkHeader, LinkInfo, LinkMessage, State};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};

use crate::netlink;

/// A network interface name as the kernel accepts it, kept NUL-terminated for libc
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InterfaceName([u8; libc::IFNAMSIZ]);

impl InterfaceName {
    pub fn as_str(&self) -> &str {
        let len = self.0.iter().position(|b| *b == 0).unwrap_or(self.0.len());
        // Only ever built from a &str, cut at a NUL
        std::str::from_utf8(&self.0[..len]).unwrap_or_default()
    }

    fn as_ptr(&self) -> *const c_char {
        self.0.as_ptr().cast()
    }
}

impl FromStr for InterfaceName {
    type Err = anyhow::Error;

    /// The kernel's rules (`dev_valid_name`): up to 15 bytes, no slash, colon or whitespace
    fn from_str(name: &str) -> anyhow::Result<Self> {
        anyhow::ensure!(
            !name.is_empty()
                && name.len() < libc::IFNAMSIZ
                && name != "."
                && name != ".."
                && !name.bytes().any(|b| b == b'/' || b == b':' || b == 0 || b.is_ascii_whitespace()),
            "{name:?} is not a valid interface name"
        );
        let mut bytes = [0; libc::IFNAMSIZ];
        bytes[..name.len()].copy_from_slice(name.as_bytes());
        Ok(Self(bytes))
    }
}

impl fmt::Display for InterfaceName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Debug for InterfaceName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.as_str())
    }
}

/// The kernel's index for the interface. An interface deleted and created again under the same
/// name gets a new one.
pub fn index(interface: &InterfaceName) -> io::Result<NonZeroU32> {
    NonZeroU32::new(unsafe { libc::if_nametoindex(interface.as_ptr()) })
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("couldn't find interface '{interface}'")))
}

fn if_nametoindex(interface: &InterfaceName) -> io::Result<u32> {
    index(interface).map(NonZeroU32::get)
}

pub fn exists(interface: &InterfaceName) -> bool {
    if_nametoindex(interface).is_ok()
}

/// Flags for a request that changes something; `NLM_F_EXCL` makes creating what exists an EEXIST
const CHANGE: u16 = NLM_F_REQUEST | NLM_F_ACK | NLM_F_EXCL | NLM_F_CREATE;

/// Creates a kernel WireGuard interface called `interface`
pub fn add_wireguard(interface: &InterfaceName) -> io::Result<()> {
    let mut message = LinkMessage::default();
    message.attributes = vec![
        link::LinkAttribute::IfName(interface.to_string()),
        link::LinkAttribute::LinkInfo(vec![LinkInfo::Kind(InfoKind::Wireguard)]),
    ];
    match netlink::route(RouteNetlinkMessage::NewLink(message), CHANGE) {
        // Created in the meantime
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => Ok(()),
        other => other.map(|_| ()),
    }
}

pub fn set_up(interface: &InterfaceName, mtu: u32) -> io::Result<()> {
    let mut message = LinkMessage::default();
    message.header = LinkHeader {
        index: if_nametoindex(interface)?,
        flags: LinkFlags::Up,
        change_mask: LinkFlags::Up,
        ..Default::default()
    };
    message.attributes = vec![link::LinkAttribute::Mtu(mtu)];
    netlink::route(RouteNetlinkMessage::SetLink(message), CHANGE)?;
    Ok(())
}

/// Whether `interface` is set up (`ip link set up`)
pub fn is_up(interface: &InterfaceName) -> io::Result<bool> {
    let mut message = LinkMessage::default();
    message.header.index = if_nametoindex(interface)?;
    let responses = netlink::route(RouteNetlinkMessage::GetLink(message), NLM_F_REQUEST | NLM_F_ACK)?;
    Ok(responses.into_iter().any(|response| {
        matches!(
            response.payload,
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(link)) if link.header.flags.contains(LinkFlags::Up)
        )
    }))
}

fn address_message(interface: &InterfaceName, addr: IpNet) -> io::Result<AddressMessage> {
    let index = if_nametoindex(interface)?;
    let (family, attributes) = match addr {
        IpNet::V4(network) => {
            let ip = IpAddr::V4(network.addr());
            (AddressFamily::Inet, vec![address::AddressAttribute::Local(ip), address::AddressAttribute::Address(ip)])
        }
        IpNet::V6(network) => {
            (AddressFamily::Inet6, vec![address::AddressAttribute::Address(IpAddr::V6(network.addr()))])
        }
    };
    let mut message = AddressMessage::default();
    message.header = AddressHeader {
        index,
        family,
        prefix_len: addr.prefix_len(),
        scope: address::AddressScope::Universe,
        ..Default::default()
    };
    message.attributes = attributes;
    Ok(message)
}

pub fn set_addr(interface: &InterfaceName, addr: IpNet) -> io::Result<()> {
    netlink::route(
        RouteNetlinkMessage::NewAddress(address_message(interface, addr)?),
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_REPLACE | NLM_F_CREATE,
    )?;
    Ok(())
}

pub fn del_addr(interface: &InterfaceName, addr: IpNet) -> io::Result<()> {
    // Not `CHANGE`: in a delete, `NLM_F_EXCL`'s bit is `NLM_F_BULK`, which address deletion
    // refuses (EOPNOTSUPP)
    let message = RouteNetlinkMessage::DelAddress(address_message(interface, addr)?);
    match netlink::route(message, NLM_F_REQUEST | NLM_F_ACK) {
        // Already gone
        Err(e) if e.raw_os_error() == Some(libc::EADDRNOTAVAIL) => Ok(()),
        other => other.map(|_| ()),
    }
}

/// Names of the links that are up, except loopback and `exclude` (our own WireGuard interface)
fn up_links(exclude: &InterfaceName) -> io::Result<Vec<String>> {
    let exclude = exclude.as_str();
    let responses = netlink::route(RouteNetlinkMessage::GetLink(LinkMessage::default()), NLM_F_DUMP | NLM_F_REQUEST)?;
    Ok(responses
        .into_iter()
        .filter_map(|response| match response {
            NetlinkMessage { payload: NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(link)), .. } => {
                Some(link)
            }
            _ => None,
        })
        .filter(|link| !link.header.flags.contains(LinkFlags::Loopback))
        .filter(|link| {
            // Container veths report "unknown", physical and virtual NICs "up"
            link.attributes.iter().any(|a| matches!(a, link::LinkAttribute::OperState(State::Up | State::Unknown)))
        })
        .filter_map(|link| {
            link.attributes.iter().find_map(|a| match a {
                link::LinkAttribute::IfName(name) => Some(name.clone()),
                _ => None,
            })
        })
        .filter(|name| *name != exclude)
        .collect())
}

/// Every global-scope address on the host, with its link's index
fn global_addrs() -> io::Result<Vec<(u32, IpNet)>> {
    let responses =
        netlink::route(RouteNetlinkMessage::GetAddress(AddressMessage::default()), NLM_F_DUMP | NLM_F_REQUEST)?;
    Ok(responses
        .into_iter()
        .filter_map(|response| match response {
            NetlinkMessage { payload: NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewAddress(addr)), .. } => {
                Some(addr)
            }
            _ => None,
        })
        .filter(|addr| addr.header.scope == address::AddressScope::Universe)
        .filter_map(|addr| own_net(&addr).map(|net| (addr.header.index, net)))
        .collect())
}

/// The host's own end of `addr`. On a point-to-point link (PPPoE, GRE, a p2p tun) `IFA_ADDRESS`
/// is the peer's address and `IFA_LOCAL` ours; elsewhere they are equal, or `IFA_LOCAL` is absent
fn own_net(addr: &AddressMessage) -> Option<IpNet> {
    let local = addr.attributes.iter().find_map(|a| match a {
        address::AddressAttribute::Local(ip) => Some(*ip),
        _ => None,
    });
    let address = || {
        addr.attributes.iter().find_map(|a| match a {
            address::AddressAttribute::Address(ip) => Some(*ip),
            _ => None,
        })
    };
    IpNet::new(local.or_else(address)?, addr.header.prefix_len).ok()
}

/// Global-scope addresses of the links that are up, except `exclude`
pub fn local_addrs(exclude: &InterfaceName) -> io::Result<Vec<IpAddr>> {
    let link_indices: Vec<u32> = up_links(exclude)?
        .iter()
        .filter_map(|name| name.parse::<InterfaceName>().ok())
        .filter_map(|name| if_nametoindex(&name).ok())
        .collect();
    Ok(global_addrs()?
        .into_iter()
        .filter(|(index, _)| link_indices.contains(index))
        .map(|(_, net)| net.addr())
        .collect())
}

/// The addresses on `interface`
pub fn interface_addrs(interface: &InterfaceName) -> io::Result<Vec<IpNet>> {
    let index = if_nametoindex(interface)?;
    Ok(global_addrs()?.into_iter().filter(|(i, _)| *i == index).map(|(_, net)| net).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(prefix_len: u8, attributes: Vec<address::AddressAttribute>) -> AddressMessage {
        let mut message = AddressMessage::default();
        message.header.prefix_len = prefix_len;
        message.attributes = attributes;
        message
    }

    #[test]
    fn a_point_to_point_address_is_our_end_not_the_peer() {
        // `ip addr` on ppp0: inet 203.0.113.5 peer 198.51.100.1/32
        let ppp = message(
            32,
            vec![
                address::AddressAttribute::Address("198.51.100.1".parse().unwrap()),
                address::AddressAttribute::Local("203.0.113.5".parse().unwrap()),
            ],
        );
        assert_eq!(own_net(&ppp), Some("203.0.113.5/32".parse().unwrap()));
    }

    #[test]
    fn a_broadcast_ipv4_address_is_read_from_either_attribute() {
        let ip: IpAddr = "192.0.2.10".parse().unwrap();
        let eth = message(24, vec![address::AddressAttribute::Address(ip), address::AddressAttribute::Local(ip)]);
        assert_eq!(own_net(&eth), Some("192.0.2.10/24".parse().unwrap()));
    }

    #[test]
    fn an_ipv6_address_without_a_peer_has_only_the_address_attribute() {
        let eth = message(64, vec![address::AddressAttribute::Address("2001:db8::1".parse().unwrap())]);
        assert_eq!(own_net(&eth), Some("2001:db8::1/64".parse().unwrap()));
    }

    #[test]
    fn a_message_without_an_address_yields_nothing() {
        assert_eq!(own_net(&message(24, vec![])), None);
    }
}
