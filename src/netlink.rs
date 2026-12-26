//! Minimal rtnetlink client for per-Pod networking (fleetr-runtime#28).
//!
//! Raw `NETLINK_ROUTE` messages over a libc socket: no `ip`/`iptables`
//! shell-outs (RULES.md #1) and no extra dependencies. Only the operations
//! the networking design (fleetr `docs/networking.md`) needs are exposed:
//! dump links/addresses/routes, create bridge and veth links, configure a
//! link (up, MTU, master, netns, name), add/remove an IPv4 address and a default
//! route.
//!
//! Every operation opens its own socket, sends one request and waits for the
//! kernel ACK (`NLM_F_ACK`) or the end of a dump (`NLMSG_DONE`). Errors keep
//! the `io::ErrorKind` implied by the kernel errno (e.g. `EEXIST` becomes
//! [`io::ErrorKind::AlreadyExists`]) and carry the operation and link name
//! in the message. Name-based helpers resolve the interface index through
//! [`list_links`] first, so a missing link is [`io::ErrorKind::NotFound`]
//! with the name in the message rather than a bare kernel `ENODEV`.

use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{FromRawFd, OwnedFd};

// rtnetlink / netlink constants from the kernel UAPI headers
// (linux/netlink.h, linux/rtnetlink.h, linux/if_link.h, linux/if_addr.h,
// linux/if_veth.h). Defined locally: libc coverage of these varies by
// version, and the values are stable ABI.
const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_DUMP: u16 = 0x0300; // NLM_F_ROOT | NLM_F_MATCH
const NLM_F_EXCL: u16 = 0x0200;
const NLM_F_CREATE: u16 = 0x0400;
const NLM_F_REPLACE: u16 = 0x0100;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLMSG_OVERRUN: u16 = 4;

const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_DELADDR: u16 = 21;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;

const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_MASTER: u16 = 10;
const IFLA_LINKINFO: u16 = 18;
const IFLA_NET_NS_PID: u16 = 19;
const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;
const VETH_INFO_PEER: u16 = 1;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;

const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;

const NLA_F_NESTED: u16 = 0x8000;
/// Attribute types carry flag bits (nested / net-byteorder) in the top two
/// bits; mask them off before comparing.
const NLA_TYPE_MASK: u16 = 0x3fff;

const IFF_UP: u32 = 0x1;
const AF_UNSPEC: u8 = 0;
const AF_INET: u8 = 2;
const RT_TABLE_MAIN: u8 = 254;
const RTPROT_STATIC: u8 = 4;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RTN_UNICAST: u8 = 1;

/// Longest interface name the kernel accepts (`IFNAMSIZ` - 1 for the NUL).
const MAX_IFNAME_LEN: usize = 15;

const NLMSGHDR_LEN: usize = 16;
const IFINFOMSG_LEN: usize = 16;
const IFADDRMSG_LEN: usize = 8;
const RTMSG_LEN: usize = 12;

/// One network link as reported by an `RTM_GETLINK` dump.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkInfo {
    pub index: u32,
    pub name: String,
    /// `ifi_flags` (`IFF_UP` etc.).
    pub flags: u32,
    pub mtu: Option<u32>,
    /// Index of the master device (e.g. the bridge), if enslaved.
    pub master: Option<u32>,
    /// Link kind from `IFLA_LINKINFO`/`IFLA_INFO_KIND` (`"bridge"`,
    /// `"veth"`, ...); `None` for plain devices such as `lo` or Ethernet.
    pub kind: Option<String>,
}

/// One IPv4 address as reported by an `RTM_GETADDR` dump.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddrInfo {
    pub ifindex: u32,
    pub addr: Ipv4Addr,
    pub prefix_len: u8,
}

/// One IPv4 route as reported by an `RTM_GETROUTE` dump. The default route
/// has `dst == 0.0.0.0` and `prefix_len == 0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteInfo {
    pub dst: Ipv4Addr,
    pub prefix_len: u8,
    pub oif: Option<u32>,
    pub gateway: Option<Ipv4Addr>,
    pub table: u8,
    /// `rtm_protocol`: who installed the route (kernel, static, or
    /// fleetr's [`crate::NODE_ROUTE_PROTOCOL`]).
    pub protocol: u8,
}

/// All links in the current network namespace.
pub fn list_links() -> io::Result<Vec<LinkInfo>> {
    let op = "list links";
    let mut sock = Socket::open(op)?;
    let seq = sock.next_seq();
    let mut msg = Msg::new(RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, seq);
    msg.push_ifinfomsg(AF_UNSPEC, 0, 0, 0);
    let payloads = sock.dump(&msg.finish(), seq, RTM_NEWLINK, op)?;
    payloads.iter().map(|p| parse_link(p)).collect()
}

/// All IPv4 addresses in the current network namespace.
pub fn list_addrs() -> io::Result<Vec<AddrInfo>> {
    let op = "list addresses";
    let mut sock = Socket::open(op)?;
    let seq = sock.next_seq();
    let mut msg = Msg::new(RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, seq);
    msg.push_ifaddrmsg(AF_INET, 0, 0, 0);
    let payloads = sock.dump(&msg.finish(), seq, RTM_NEWADDR, op)?;
    let mut addrs = Vec::new();
    for payload in &payloads {
        // The request already asks for AF_INET only; skip anything else the
        // kernel might still return instead of failing the whole dump.
        if let Some(addr) = parse_addr(payload)? {
            addrs.push(addr);
        }
    }
    Ok(addrs)
}

/// IPv4 routes in the main table of the current network namespace, as
/// returned by the kernel (including the default route). Entries from other
/// tables (e.g. the local table) are filtered out.
pub fn list_routes() -> io::Result<Vec<RouteInfo>> {
    let op = "list routes";
    let mut sock = Socket::open(op)?;
    let seq = sock.next_seq();
    let mut msg = Msg::new(RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, seq);
    msg.push_rtmsg(AF_INET, 0, 0, 0, 0, 0);
    let payloads = sock.dump(&msg.finish(), seq, RTM_NEWROUTE, op)?;
    let mut routes = Vec::new();
    for payload in &payloads {
        if let Some(route) = parse_route(payload)? {
            if route.table == RT_TABLE_MAIN {
                routes.push(route);
            }
        }
    }
    Ok(routes)
}

/// Create a bridge named `name`. Fails with
/// [`io::ErrorKind::AlreadyExists`] if the name is taken.
pub fn create_bridge(name: &str) -> io::Result<()> {
    validate_name(name)?;
    let op = format!("create bridge {name:?}");
    let mut sock = Socket::open(&op)?;
    let seq = sock.next_seq();
    let mut msg = Msg::new(
        RTM_NEWLINK,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        seq,
    );
    msg.push_ifinfomsg(AF_UNSPEC, 0, 0, 0);
    msg.attr_str(IFLA_IFNAME, name);
    let linkinfo = msg.nested_start(IFLA_LINKINFO);
    msg.attr_str(IFLA_INFO_KIND, "bridge");
    msg.nested_end(linkinfo);
    sock.request_ack(&msg.finish(), seq, &op)
}

/// Create a veth pair: `host` in this namespace, `peer` as the other end
/// (to be moved into the Pod netns with [`move_to_netns`]). Fails with
/// [`io::ErrorKind::AlreadyExists`] if either name is taken.
pub fn create_veth(host: &str, peer: &str) -> io::Result<()> {
    validate_name(host)?;
    validate_name(peer)?;
    let op = format!("create veth pair {host:?}/{peer:?}");
    let mut sock = Socket::open(&op)?;
    let seq = sock.next_seq();
    let mut msg = Msg::new(
        RTM_NEWLINK,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        seq,
    );
    msg.push_ifinfomsg(AF_UNSPEC, 0, 0, 0);
    msg.attr_str(IFLA_IFNAME, host);
    let linkinfo = msg.nested_start(IFLA_LINKINFO);
    msg.attr_str(IFLA_INFO_KIND, "veth");
    let data = msg.nested_start(IFLA_INFO_DATA);
    let peer_attr = msg.nested_start(VETH_INFO_PEER);
    // The peer payload starts with an ifinfomsg, then peer attributes.
    msg.push_ifinfomsg(AF_UNSPEC, 0, 0, 0);
    msg.attr_str(IFLA_IFNAME, peer);
    msg.nested_end(peer_attr);
    msg.nested_end(data);
    msg.nested_end(linkinfo);
    sock.request_ack(&msg.finish(), seq, &op)
}

/// Delete the link named `name` (deleting one veth end deletes the pair).
/// Fails with [`io::ErrorKind::NotFound`] if there is no such link.
pub fn delete_link(name: &str) -> io::Result<()> {
    let op = format!("delete link {name:?}");
    let index = resolve_index(name, &op)?;
    let mut sock = Socket::open(&op)?;
    let seq = sock.next_seq();
    let mut msg = Msg::new(RTM_DELLINK, NLM_F_REQUEST | NLM_F_ACK, seq);
    msg.push_ifinfomsg(AF_UNSPEC, index, 0, 0);
    sock.request_ack(&msg.finish(), seq, &op)
}

/// Bring the link named `name` administratively up (`IFF_UP`).
pub fn set_link_up(name: &str) -> io::Result<()> {
    let op = format!("set link {name:?} up");
    let index = resolve_index(name, &op)?;
    modify_link(index, IFF_UP, IFF_UP, &op, |_| {})
}

/// Set the MTU of the link named `name`.
pub fn set_mtu(name: &str, mtu: u32) -> io::Result<()> {
    if mtu == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("set MTU of link {name:?}: MTU must not be 0"),
        ));
    }
    let op = format!("set MTU of link {name:?} to {mtu}");
    let index = resolve_index(name, &op)?;
    modify_link(index, 0, 0, &op, |msg| msg.attr_u32(IFLA_MTU, mtu))
}

/// Enslave the link named `name` to the master device `master_index`
/// (0 detaches it from any master).
pub fn set_master(name: &str, master_index: u32) -> io::Result<()> {
    let op = format!("set master of link {name:?} to index {master_index}");
    let index = resolve_index(name, &op)?;
    modify_link(index, 0, 0, &op, |msg| {
        msg.attr_u32(IFLA_MASTER, master_index)
    })
}

/// Move the link named `name` into the network namespace of process `pid`.
/// The link disappears from this namespace (and comes up down there).
pub fn move_to_netns(name: &str, pid: i32) -> io::Result<()> {
    if pid <= 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("move link {name:?} to netns: pid must be positive, got {pid}"),
        ));
    }
    let op = format!("move link {name:?} to netns of pid {pid}");
    let index = resolve_index(name, &op)?;
    modify_link(index, 0, 0, &op, |msg| {
        msg.attr_u32(IFLA_NET_NS_PID, pid as u32)
    })
}

/// Rename the link `old` to `new`. The link must be down for the rename to
/// succeed on most device types.
pub fn rename_link(old: &str, new: &str) -> io::Result<()> {
    validate_name(new)?;
    let op = format!("rename link {old:?} to {new:?}");
    let index = resolve_index(old, &op)?;
    modify_link(index, 0, 0, &op, |msg| msg.attr_str(IFLA_IFNAME, new))
}

/// Add IPv4 address `addr`/`prefix_len` to the link named `ifname`. Fails
/// with [`io::ErrorKind::AlreadyExists`] if the address is already present.
pub fn add_addr(ifname: &str, addr: Ipv4Addr, prefix_len: u8) -> io::Result<()> {
    if prefix_len > 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("add address {addr}/{prefix_len} to link {ifname:?}: prefix length over 32"),
        ));
    }
    let op = format!("add address {addr}/{prefix_len} to link {ifname:?}");
    let index = resolve_index(ifname, &op)?;
    let mut sock = Socket::open(&op)?;
    let seq = sock.next_seq();
    let mut msg = Msg::new(
        RTM_NEWADDR,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        seq,
    );
    msg.push_ifaddrmsg(AF_INET, prefix_len, RT_SCOPE_UNIVERSE, index);
    msg.attr(IFA_LOCAL, &addr.octets());
    msg.attr(IFA_ADDRESS, &addr.octets());
    sock.request_ack(&msg.finish(), seq, &op)
}

/// Remove IPv4 address `addr`/`prefix_len` from the link named `ifname`.
/// Fails with [`io::ErrorKind::NotFound`] if the link or the address is
/// absent.
pub fn delete_addr(ifname: &str, addr: Ipv4Addr, prefix_len: u8) -> io::Result<()> {
    if prefix_len > 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "delete address {addr}/{prefix_len} from link {ifname:?}: prefix length over 32"
            ),
        ));
    }
    let op = format!("delete address {addr}/{prefix_len} from link {ifname:?}");
    let index = resolve_index(ifname, &op)?;
    let mut sock = Socket::open(&op)?;
    let seq = sock.next_seq();
    let mut msg = Msg::new(RTM_DELADDR, NLM_F_REQUEST | NLM_F_ACK, seq);
    msg.push_ifaddrmsg(AF_INET, prefix_len, RT_SCOPE_UNIVERSE, index);
    msg.attr(IFA_LOCAL, &addr.octets());
    msg.attr(IFA_ADDRESS, &addr.octets());
    sock.request_ack(&msg.finish(), seq, &op)
}

/// Add a default route (`0.0.0.0/0`) via `gateway` on the link named
/// `ifname`, in the main table. Fails with
/// [`io::ErrorKind::AlreadyExists`] if a default route already exists.
pub fn add_default_route(ifname: &str, gateway: Ipv4Addr) -> io::Result<()> {
    let op = format!("add default route via {gateway} dev {ifname:?}");
    let index = resolve_index(ifname, &op)?;
    let mut sock = Socket::open(&op)?;
    let seq = sock.next_seq();
    let mut msg = Msg::new(
        RTM_NEWROUTE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        seq,
    );
    msg.push_rtmsg(
        AF_INET,
        0,
        RT_TABLE_MAIN,
        RTPROT_STATIC,
        RT_SCOPE_UNIVERSE,
        RTN_UNICAST,
    );
    msg.attr(RTA_GATEWAY, &gateway.octets());
    msg.attr_u32(RTA_OIF, index);
    sock.request_ack(&msg.finish(), seq, &op)
}

/// Install or atomically replace the route `dst`/`prefix_len` via
/// `gateway` in the main table, tagged with `protocol` so reconciliation
/// can tell its own routes from the operator's (fleetr-runtime#38).
/// Replace semantics: an address change for a slice is one
/// `RTM_NEWROUTE`, never a delete-then-add gap. The kernel rejects an
/// off-link gateway (`Nexthop has invalid gateway`); callers check
/// on-link first for a legible error.
pub fn replace_route(
    dst: Ipv4Addr,
    prefix_len: u8,
    gateway: Ipv4Addr,
    protocol: u8,
) -> io::Result<()> {
    validate_route(dst, prefix_len, gateway)?;
    let op = format!("replace route {dst}/{prefix_len} via {gateway} proto {protocol}");
    let mut sock = Socket::open(&op)?;
    let seq = sock.next_seq();
    let mut msg = Msg::new(
        RTM_NEWROUTE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
    );
    msg.push_rtmsg(
        AF_INET,
        prefix_len,
        RT_TABLE_MAIN,
        protocol,
        RT_SCOPE_UNIVERSE,
        RTN_UNICAST,
    );
    msg.attr(RTA_DST, &dst.octets());
    msg.attr(RTA_GATEWAY, &gateway.octets());
    sock.request_ack(&msg.finish(), seq, &op)
}

/// Withdraw the route `dst`/`prefix_len` via `gateway` tagged `protocol`
/// from the main table. Fails with [`io::ErrorKind::NotFound`] if absent.
pub fn delete_route(
    dst: Ipv4Addr,
    prefix_len: u8,
    gateway: Ipv4Addr,
    protocol: u8,
) -> io::Result<()> {
    validate_route(dst, prefix_len, gateway)?;
    let op = format!("delete route {dst}/{prefix_len} via {gateway} proto {protocol}");
    let mut sock = Socket::open(&op)?;
    let seq = sock.next_seq();
    let mut msg = Msg::new(RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK, seq);
    msg.push_rtmsg(
        AF_INET,
        prefix_len,
        RT_TABLE_MAIN,
        protocol,
        RT_SCOPE_UNIVERSE,
        RTN_UNICAST,
    );
    msg.attr(RTA_DST, &dst.octets());
    msg.attr(RTA_GATEWAY, &gateway.octets());
    sock.request_ack(&msg.finish(), seq, &op)
}

fn validate_route(dst: Ipv4Addr, prefix_len: u8, gateway: Ipv4Addr) -> io::Result<()> {
    if prefix_len > 32 || gateway.is_unspecified() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("route {dst}/{prefix_len} via {gateway}: bad prefix length or gateway"),
        ));
    }
    Ok(())
}

/// Shared `RTM_NEWLINK` modify path (no `NLM_F_CREATE`): set `flags` bits
/// selected by `change`, plus whatever attributes `add_attrs` appends.
fn modify_link(
    index: u32,
    flags: u32,
    change: u32,
    op: &str,
    add_attrs: impl FnOnce(&mut Msg),
) -> io::Result<()> {
    let mut sock = Socket::open(op)?;
    let seq = sock.next_seq();
    let mut msg = Msg::new(RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, seq);
    msg.push_ifinfomsg(AF_UNSPEC, index, flags, change);
    add_attrs(&mut msg);
    sock.request_ack(&msg.finish(), seq, op)
}

/// Index of the link named `name`, or `NotFound` naming it.
fn resolve_index(name: &str, op: &str) -> io::Result<u32> {
    let links = list_links().map_err(|e| with_context(op, e))?;
    links
        .iter()
        .find(|link| link.name == name)
        .map(|link| link.index)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("{op}: no link named {name:?}"),
            )
        })
}

fn validate_name(name: &str) -> io::Result<()> {
    if name.is_empty() || name.len() > MAX_IFNAME_LEN || name.contains(['\0', '/']) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid interface name {name:?} (1-{MAX_IFNAME_LEN} bytes, no NUL or '/')"),
        ));
    }
    Ok(())
}

/// Re-wrap an error with operation context, preserving its kind.
fn with_context(op: &str, err: io::Error) -> io::Error {
    io::Error::new(err.kind(), format!("{op}: {err}"))
}

fn errno_error(op: &str, errno: i32) -> io::Error {
    with_context(op, io::Error::from_raw_os_error(errno))
}

fn invalid_data(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("malformed netlink message: {what}"),
    )
}

// ---------------------------------------------------------------------------
// Message building
// ---------------------------------------------------------------------------

/// A netlink message under construction: `nlmsghdr`, a fixed-size family
/// struct (`ifinfomsg`/`ifaddrmsg`/`rtmsg`), then aligned attributes.
struct Msg {
    buf: Vec<u8>,
}

impl Msg {
    fn new(msg_type: u16, flags: u16, seq: u32) -> Self {
        let mut buf = vec![0u8; NLMSGHDR_LEN];
        buf[4..6].copy_from_slice(&msg_type.to_ne_bytes());
        buf[6..8].copy_from_slice(&flags.to_ne_bytes());
        buf[8..12].copy_from_slice(&seq.to_ne_bytes());
        // nlmsg_len is patched in finish(); nlmsg_pid stays 0 (kernel).
        Msg { buf }
    }

    fn push_ifinfomsg(&mut self, family: u8, index: u32, flags: u32, change: u32) {
        let start = self.buf.len();
        self.buf.resize(start + IFINFOMSG_LEN, 0);
        self.buf[start] = family;
        // ifi_type (u16) and padding stay 0.
        self.buf[start + 4..start + 8].copy_from_slice(&(index as i32).to_ne_bytes());
        self.buf[start + 8..start + 12].copy_from_slice(&flags.to_ne_bytes());
        self.buf[start + 12..start + 16].copy_from_slice(&change.to_ne_bytes());
    }

    fn push_ifaddrmsg(&mut self, family: u8, prefix_len: u8, scope: u8, index: u32) {
        let start = self.buf.len();
        self.buf.resize(start + IFADDRMSG_LEN, 0);
        self.buf[start] = family;
        self.buf[start + 1] = prefix_len;
        // ifa_flags stays 0.
        self.buf[start + 3] = scope;
        self.buf[start + 4..start + 8].copy_from_slice(&index.to_ne_bytes());
    }

    fn push_rtmsg(
        &mut self,
        family: u8,
        dst_len: u8,
        table: u8,
        protocol: u8,
        scope: u8,
        route_type: u8,
    ) {
        let start = self.buf.len();
        self.buf.resize(start + RTMSG_LEN, 0);
        self.buf[start] = family;
        self.buf[start + 1] = dst_len;
        // rtm_src_len and rtm_tos stay 0.
        self.buf[start + 4] = table;
        self.buf[start + 5] = protocol;
        self.buf[start + 6] = scope;
        self.buf[start + 7] = route_type;
        // rtm_flags (u32) stays 0.
    }

    /// Append one attribute: `rtattr` header, payload, zero padding up to a
    /// 4-byte boundary (`NLA_ALIGNTO`). The length field covers header and
    /// payload but not the padding.
    fn attr(&mut self, attr_type: u16, payload: &[u8]) {
        let len = 4 + payload.len();
        self.buf.extend_from_slice(&(len as u16).to_ne_bytes());
        self.buf.extend_from_slice(&attr_type.to_ne_bytes());
        self.buf.extend_from_slice(payload);
        let padding = align4(len) - len;
        self.buf.resize(self.buf.len() + padding, 0);
    }

    /// Append a NUL-terminated string attribute (interface names, kinds).
    fn attr_str(&mut self, attr_type: u16, value: &str) {
        let mut payload = value.as_bytes().to_vec();
        payload.push(0);
        self.attr(attr_type, &payload);
    }

    fn attr_u32(&mut self, attr_type: u16, value: u32) {
        self.attr(attr_type, &value.to_ne_bytes());
    }

    /// Start a nested attribute; returns the offset to pass to
    /// [`Msg::nested_end`]. Sets `NLA_F_NESTED`, as iproute2 does.
    fn nested_start(&mut self, attr_type: u16) -> usize {
        let offset = self.buf.len();
        // Length placeholder, patched by nested_end.
        self.buf.extend_from_slice(&0u16.to_ne_bytes());
        self.buf
            .extend_from_slice(&(attr_type | NLA_F_NESTED).to_ne_bytes());
        offset
    }

    fn nested_end(&mut self, offset: usize) {
        let len = self.buf.len() - offset;
        self.buf[offset..offset + 2].copy_from_slice(&(len as u16).to_ne_bytes());
    }

    fn finish(mut self) -> Vec<u8> {
        let len = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&len.to_ne_bytes());
        self.buf
    }
}

fn align4(len: usize) -> usize {
    (len + 3) & !3
}

// ---------------------------------------------------------------------------
// Socket I/O
// ---------------------------------------------------------------------------

#[repr(C)]
struct SockaddrNl {
    nl_family: u16,
    nl_pad: u16,
    nl_pid: u32,
    nl_groups: u32,
}

/// One `NETLINK_ROUTE` socket. Sequence numbers increase per request so
/// replies can be matched to the request that produced them.
struct Socket {
    fd: OwnedFd,
    seq: u32,
}

impl Socket {
    fn open(op: &str) -> io::Result<Self> {
        // SAFETY: socket(2) with constant arguments; the returned fd is
        // checked and immediately owned by OwnedFd.
        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if raw < 0 {
            return Err(with_context(op, io::Error::last_os_error()));
        }
        // SAFETY: raw is a fresh, valid fd owned by nobody else.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let sock = Socket { fd, seq: 0 };

        // Bind with pid 0 so the kernel assigns a port id for replies, and
        // cap how long a reply may take so a wedged kernel path cannot hang
        // the caller forever.
        let addr = SockaddrNl {
            nl_family: libc::AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: 0,
            nl_groups: 0,
        };
        // SAFETY: addr is a live SockaddrNl (kernel sockaddr_nl layout) and
        // the length matches its size.
        let rc = unsafe {
            libc::bind(
                sock.raw_fd(),
                &addr as *const SockaddrNl as *const libc::sockaddr,
                std::mem::size_of::<SockaddrNl>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(with_context(op, io::Error::last_os_error()));
        }
        let timeout = libc::timeval {
            tv_sec: 10,
            tv_usec: 0,
        };
        // SAFETY: timeout is a live timeval and the length matches its size.
        let rc = unsafe {
            libc::setsockopt(
                sock.raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &timeout as *const libc::timeval as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(with_context(op, io::Error::last_os_error()));
        }
        Ok(sock)
    }

    fn raw_fd(&self) -> libc::c_int {
        std::os::fd::AsRawFd::as_raw_fd(&self.fd)
    }

    fn next_seq(&mut self) -> u32 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    fn send(&self, msg: &[u8], op: &str) -> io::Result<()> {
        loop {
            // SAFETY: msg is a live slice; its pointer/length describe it
            // exactly, and flags 0 needs no destination (kernel is the peer
            // for an unconnected NETLINK_ROUTE socket).
            let sent = unsafe {
                libc::send(
                    self.raw_fd(),
                    msg.as_ptr() as *const libc::c_void,
                    msg.len(),
                    0,
                )
            };
            if sent >= 0 {
                if sent as usize == msg.len() {
                    return Ok(());
                }
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    format!("{op}: short netlink send ({sent} of {} bytes)", msg.len()),
                ));
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(with_context(op, err));
            }
        }
    }

    fn recv(&self, buf: &mut [u8], op: &str) -> io::Result<usize> {
        loop {
            // SAFETY: buf is a live mutable slice; its pointer/length
            // describe the writable region exactly.
            let received = unsafe {
                libc::recv(
                    self.raw_fd(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                    0,
                )
            };
            if received > 0 {
                return Ok(received as usize);
            }
            if received == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("{op}: netlink socket closed by kernel"),
                ));
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(with_context(op, err));
            }
        }
    }

    /// Send a mutation request and wait for its `NLMSG_ERROR` ACK: error 0
    /// is success, a negative error is `-errno`.
    fn request_ack(&mut self, msg: &[u8], seq: u32, op: &str) -> io::Result<()> {
        self.send(msg, op)?;
        let mut buf = vec![0u8; 8192];
        loop {
            let n = self.recv(&mut buf, op)?;
            for message in Messages::new(&buf[..n]) {
                let message = message?;
                if message.seq != seq {
                    continue;
                }
                match message.msg_type {
                    NLMSG_ERROR => return ack_result(message.payload, op),
                    NLMSG_OVERRUN => {
                        return Err(io::Error::new(
                            io::ErrorKind::WouldBlock,
                            format!("{op}: netlink reply overrun"),
                        ))
                    }
                    // Anything else (e.g. an echoed notification) is not
                    // our ACK; keep waiting for it.
                    _ => continue,
                }
            }
        }
    }

    /// Send a dump request and collect the payloads of all `want_type`
    /// messages until `NLMSG_DONE`.
    fn dump(&mut self, msg: &[u8], seq: u32, want_type: u16, op: &str) -> io::Result<Vec<Vec<u8>>> {
        self.send(msg, op)?;
        let mut payloads = Vec::new();
        let mut buf = vec![0u8; 32768];
        loop {
            let n = self.recv(&mut buf, op)?;
            for message in Messages::new(&buf[..n]) {
                let message = message?;
                if message.seq != seq {
                    continue;
                }
                match message.msg_type {
                    NLMSG_DONE => {
                        // The done payload is an int error code (usually 0).
                        if message.payload.len() >= 4 {
                            let code = i32::from_ne_bytes(
                                message.payload[..4].try_into().expect("4 bytes"),
                            );
                            if code != 0 {
                                return Err(errno_error(op, code.abs()));
                            }
                        }
                        return Ok(payloads);
                    }
                    NLMSG_ERROR => return ack_result(message.payload, op).map(|()| payloads),
                    NLMSG_OVERRUN => {
                        return Err(io::Error::new(
                            io::ErrorKind::WouldBlock,
                            format!("{op}: netlink dump overrun; retry"),
                        ))
                    }
                    t if t == want_type => payloads.push(message.payload.to_vec()),
                    _ => continue,
                }
            }
        }
    }
}

/// Interpret an `NLMSG_ERROR` payload (`nlmsgerr`): `error == 0` is a plain
/// ACK, `error < 0` is `-errno`.
fn ack_result(payload: &[u8], op: &str) -> io::Result<()> {
    if payload.len() < 4 {
        return Err(invalid_data("NLMSG_ERROR payload shorter than nlmsgerr"));
    }
    let error = i32::from_ne_bytes(payload[..4].try_into().expect("4 bytes"));
    if error == 0 {
        Ok(())
    } else {
        Err(errno_error(op, error.abs()))
    }
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

/// One `nlmsghdr` plus its payload, borrowed from a receive buffer.
struct Message<'a> {
    msg_type: u16,
    seq: u32,
    payload: &'a [u8],
}

/// Iterator over the messages packed into one receive buffer. Each message
/// starts at a 4-byte-aligned offset; `nlmsg_len` excludes trailing padding.
struct Messages<'a> {
    buf: &'a [u8],
}

impl<'a> Messages<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Messages { buf }
    }
}

impl<'a> Iterator for Messages<'a> {
    type Item = io::Result<Message<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.buf.len() < NLMSGHDR_LEN {
            // Trailing padding after the last message is fine; a partial
            // header is not.
            if self.buf.iter().all(|&b| b == 0) {
                self.buf = &[];
                return None;
            }
            let rest = std::mem::take(&mut self.buf);
            let _ = rest;
            return Some(Err(invalid_data("partial nlmsghdr at end of buffer")));
        }
        let len = u32::from_ne_bytes(self.buf[..4].try_into().expect("4 bytes")) as usize;
        if len < NLMSGHDR_LEN || len > self.buf.len() {
            self.buf = &[];
            return Some(Err(invalid_data("nlmsg_len out of bounds")));
        }
        let msg_type = u16::from_ne_bytes(self.buf[4..6].try_into().expect("2 bytes"));
        let seq = u32::from_ne_bytes(self.buf[8..12].try_into().expect("4 bytes"));
        let payload = &self.buf[NLMSGHDR_LEN..len];
        let advance = align4(len).min(self.buf.len());
        self.buf = &self.buf[advance..];
        Some(Ok(Message {
            msg_type,
            seq,
            payload,
        }))
    }
}

/// Iterator over `rtattr`s in a payload region. Yields
/// `(type with flag bits masked off, payload)`.
struct Attrs<'a> {
    buf: &'a [u8],
}

impl<'a> Attrs<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Attrs { buf }
    }
}

impl<'a> Iterator for Attrs<'a> {
    type Item = io::Result<(u16, &'a [u8])>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.buf.is_empty() {
            return None;
        }
        if self.buf.len() < 4 {
            self.buf = &[];
            return Some(Err(invalid_data("partial rtattr header")));
        }
        let len = u16::from_ne_bytes(self.buf[..2].try_into().expect("2 bytes")) as usize;
        let raw_type = u16::from_ne_bytes(self.buf[2..4].try_into().expect("2 bytes"));
        if len < 4 || len > self.buf.len() {
            self.buf = &[];
            return Some(Err(invalid_data("rtattr length out of bounds")));
        }
        let payload = &self.buf[4..len];
        // The final attribute may arrive without its padding; never advance
        // past the buffer.
        let advance = align4(len).min(self.buf.len());
        self.buf = &self.buf[advance..];
        Some(Ok((raw_type & NLA_TYPE_MASK, payload)))
    }
}

fn attr_u32(payload: &[u8]) -> Option<u32> {
    payload
        .get(..4)
        .map(|b| u32::from_ne_bytes(b.try_into().expect("4 bytes")))
}

fn attr_ipv4(payload: &[u8]) -> Option<Ipv4Addr> {
    payload
        .get(..4)
        .map(|b| Ipv4Addr::new(b[0], b[1], b[2], b[3]))
}

fn attr_str(payload: &[u8]) -> String {
    let end = payload
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(payload.len());
    String::from_utf8_lossy(&payload[..end]).into_owned()
}

fn parse_link(payload: &[u8]) -> io::Result<LinkInfo> {
    if payload.len() < IFINFOMSG_LEN {
        return Err(invalid_data("RTM_NEWLINK payload shorter than ifinfomsg"));
    }
    let index = i32::from_ne_bytes(payload[4..8].try_into().expect("4 bytes"));
    let flags = u32::from_ne_bytes(payload[8..12].try_into().expect("4 bytes"));
    let mut link = LinkInfo {
        index: index.max(0) as u32,
        name: String::new(),
        flags,
        mtu: None,
        master: None,
        kind: None,
    };
    for attr in Attrs::new(&payload[IFINFOMSG_LEN..]) {
        let (attr_type, value) = attr?;
        match attr_type {
            IFLA_IFNAME => link.name = attr_str(value),
            IFLA_MTU => link.mtu = attr_u32(value),
            IFLA_MASTER => link.master = attr_u32(value),
            IFLA_LINKINFO => {
                for nested in Attrs::new(value) {
                    let (nested_type, nested_value) = nested?;
                    if nested_type == IFLA_INFO_KIND {
                        link.kind = Some(attr_str(nested_value));
                    }
                }
            }
            _ => {}
        }
    }
    Ok(link)
}

/// `Ok(None)` for non-IPv4 entries, which callers skip.
fn parse_addr(payload: &[u8]) -> io::Result<Option<AddrInfo>> {
    if payload.len() < IFADDRMSG_LEN {
        return Err(invalid_data("RTM_NEWADDR payload shorter than ifaddrmsg"));
    }
    if payload[0] != AF_INET {
        return Ok(None);
    }
    let prefix_len = payload[1];
    let ifindex = u32::from_ne_bytes(payload[4..8].try_into().expect("4 bytes"));
    let mut local = None;
    let mut address = None;
    for attr in Attrs::new(&payload[IFADDRMSG_LEN..]) {
        let (attr_type, value) = attr?;
        match attr_type {
            IFA_LOCAL => local = attr_ipv4(value),
            IFA_ADDRESS => address = attr_ipv4(value),
            _ => {}
        }
    }
    // IFA_LOCAL is the interface's own address; IFA_ADDRESS is the peer on
    // point-to-point links and equals IFA_LOCAL otherwise.
    match local.or(address) {
        Some(addr) => Ok(Some(AddrInfo {
            ifindex,
            addr,
            prefix_len,
        })),
        None => Ok(None),
    }
}

/// `Ok(None)` for non-IPv4 entries, which callers skip.
fn parse_route(payload: &[u8]) -> io::Result<Option<RouteInfo>> {
    if payload.len() < RTMSG_LEN {
        return Err(invalid_data("RTM_NEWROUTE payload shorter than rtmsg"));
    }
    if payload[0] != AF_INET {
        return Ok(None);
    }
    let mut route = RouteInfo {
        dst: Ipv4Addr::UNSPECIFIED,
        prefix_len: payload[1],
        oif: None,
        gateway: None,
        table: payload[4],
        protocol: payload[5],
    };
    for attr in Attrs::new(&payload[RTMSG_LEN..]) {
        let (attr_type, value) = attr?;
        match attr_type {
            RTA_DST => {
                if let Some(dst) = attr_ipv4(value) {
                    route.dst = dst;
                }
            }
            RTA_GATEWAY => route.gateway = attr_ipv4(value),
            RTA_OIF => route.oif = attr_u32(value),
            _ => {}
        }
    }
    Ok(Some(route))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hand-rolled attribute writer for building synthetic kernel buffers
    /// independently of `Msg`, so encode and parse cannot share a bug.
    fn raw_attr(buf: &mut Vec<u8>, attr_type: u16, payload: &[u8]) {
        let len = 4 + payload.len();
        buf.extend_from_slice(&(len as u16).to_ne_bytes());
        buf.extend_from_slice(&attr_type.to_ne_bytes());
        buf.extend_from_slice(payload);
        let padding = align4(buf.len()) - buf.len();
        buf.resize(buf.len() + padding, 0);
    }

    fn raw_message(msg_type: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&((NLMSGHDR_LEN + payload.len()) as u32).to_ne_bytes());
        buf.extend_from_slice(&msg_type.to_ne_bytes());
        buf.extend_from_slice(&0u16.to_ne_bytes()); // flags
        buf.extend_from_slice(&seq.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes()); // pid
        buf.extend_from_slice(payload);
        let padding = align4(buf.len()) - buf.len();
        buf.resize(buf.len() + padding, 0);
        buf
    }

    #[test]
    fn attr_encoding_is_aligned_and_zero_padded() {
        let mut msg = Msg::new(RTM_NEWLINK, NLM_F_REQUEST, 7);
        // "ab\0": header 4 + payload 3 = 7, padded to 8 with one zero byte.
        msg.attr_str(IFLA_IFNAME, "ab");
        msg.attr_u32(IFLA_MTU, 1400);
        let buf = msg.finish();
        assert_eq!(
            u32::from_ne_bytes(buf[..4].try_into().unwrap()) as usize,
            buf.len()
        );
        let attrs = &buf[NLMSGHDR_LEN..];
        assert_eq!(u16::from_ne_bytes(attrs[0..2].try_into().unwrap()), 7);
        assert_eq!(&attrs[4..7], b"ab\0");
        assert_eq!(attrs[7], 0, "padding byte must be zero");
        // The next attribute starts exactly at the aligned offset; a
        // misaligned encoder would put it at 7 and corrupt the parse.
        assert_eq!(u16::from_ne_bytes(attrs[8..10].try_into().unwrap()), 8);
        assert_eq!(
            u16::from_ne_bytes(attrs[10..12].try_into().unwrap()),
            IFLA_MTU
        );
        assert_eq!(u32::from_ne_bytes(attrs[12..16].try_into().unwrap()), 1400);
    }

    #[test]
    fn nested_attr_length_covers_children_and_sets_flag() {
        let mut msg = Msg::new(RTM_NEWLINK, NLM_F_REQUEST, 1);
        let linkinfo = msg.nested_start(IFLA_LINKINFO);
        msg.attr_str(IFLA_INFO_KIND, "veth");
        msg.nested_end(linkinfo);
        let buf = msg.finish();
        let attrs = &buf[NLMSGHDR_LEN..];
        // Outer: 4 header + inner (4 header + "veth\0" 5 -> padded 12) = 16.
        assert_eq!(u16::from_ne_bytes(attrs[0..2].try_into().unwrap()), 16);
        assert_eq!(
            u16::from_ne_bytes(attrs[2..4].try_into().unwrap()),
            IFLA_LINKINFO | NLA_F_NESTED
        );
        // And the parser must see through the nested flag.
        let parsed: Vec<_> = Attrs::new(attrs).collect::<io::Result<Vec<_>>>().unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].0, IFLA_LINKINFO);
        let inner: Vec<_> = Attrs::new(parsed[0].1)
            .collect::<io::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(inner, vec![(IFLA_INFO_KIND, b"veth\0".as_slice())]);
    }

    #[test]
    fn parses_synthetic_link_dump() {
        // Link 1: name "ab" forces attribute padding; if padding were
        // mishandled, every following attribute (and link 2) would break.
        let mut payload1 = vec![0u8; IFINFOMSG_LEN];
        payload1[4..8].copy_from_slice(&5i32.to_ne_bytes());
        payload1[8..12].copy_from_slice(&IFF_UP.to_ne_bytes());
        raw_attr(&mut payload1, IFLA_IFNAME, b"ab\0");
        raw_attr(&mut payload1, IFLA_MTU, &1400u32.to_ne_bytes());
        raw_attr(&mut payload1, IFLA_MASTER, &9u32.to_ne_bytes());
        let mut linkinfo = Vec::new();
        raw_attr(&mut linkinfo, IFLA_INFO_KIND, b"veth\0");
        raw_attr(&mut payload1, IFLA_LINKINFO | NLA_F_NESTED, &linkinfo);

        let mut payload2 = vec![0u8; IFINFOMSG_LEN];
        payload2[4..8].copy_from_slice(&9i32.to_ne_bytes());
        raw_attr(&mut payload2, IFLA_IFNAME, b"fleetr0\0");
        let mut linkinfo2 = Vec::new();
        raw_attr(&mut linkinfo2, IFLA_INFO_KIND, b"bridge\0");
        raw_attr(&mut payload2, IFLA_LINKINFO, &linkinfo2);

        let mut buf = raw_message(RTM_NEWLINK, 3, &payload1);
        buf.extend_from_slice(&raw_message(RTM_NEWLINK, 3, &payload2));

        let links: Vec<LinkInfo> = Messages::new(&buf)
            .map(|m| parse_link(m.unwrap().payload))
            .collect::<io::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            links,
            vec![
                LinkInfo {
                    index: 5,
                    name: "ab".to_string(),
                    flags: IFF_UP,
                    mtu: Some(1400),
                    master: Some(9),
                    kind: Some("veth".to_string()),
                },
                LinkInfo {
                    index: 9,
                    name: "fleetr0".to_string(),
                    flags: 0,
                    mtu: None,
                    master: None,
                    kind: Some("bridge".to_string()),
                },
            ]
        );
    }

    #[test]
    fn parses_synthetic_addr_and_route_dumps() {
        let mut addr_payload = vec![0u8; IFADDRMSG_LEN];
        addr_payload[0] = AF_INET;
        addr_payload[1] = 24;
        addr_payload[4..8].copy_from_slice(&5u32.to_ne_bytes());
        raw_attr(&mut addr_payload, IFA_ADDRESS, &[10, 88, 0, 2]);
        raw_attr(&mut addr_payload, IFA_LOCAL, &[10, 88, 0, 2]);
        let buf = raw_message(RTM_NEWADDR, 1, &addr_payload);
        let message = Messages::new(&buf).next().unwrap().unwrap();
        assert_eq!(
            parse_addr(message.payload).unwrap(),
            Some(AddrInfo {
                ifindex: 5,
                addr: Ipv4Addr::new(10, 88, 0, 2),
                prefix_len: 24,
            })
        );

        // Default route: no RTA_DST attribute at all.
        let mut route_payload = vec![0u8; RTMSG_LEN];
        route_payload[0] = AF_INET;
        route_payload[1] = 0; // dst_len
        route_payload[4] = RT_TABLE_MAIN;
        raw_attr(&mut route_payload, RTA_GATEWAY, &[10, 88, 0, 1]);
        raw_attr(&mut route_payload, RTA_OIF, &5u32.to_ne_bytes());
        let buf = raw_message(RTM_NEWROUTE, 1, &route_payload);
        let message = Messages::new(&buf).next().unwrap().unwrap();
        assert_eq!(
            parse_route(message.payload).unwrap(),
            Some(RouteInfo {
                dst: Ipv4Addr::UNSPECIFIED,
                prefix_len: 0,
                oif: Some(5),
                gateway: Some(Ipv4Addr::new(10, 88, 0, 1)),
                table: RT_TABLE_MAIN,
                protocol: 0,
            })
        );

        // Non-IPv4 entries are skipped, not errors.
        let mut v6_payload = vec![0u8; IFADDRMSG_LEN];
        v6_payload[0] = 10; // AF_INET6
        assert_eq!(parse_addr(&v6_payload).unwrap(), None);
    }

    #[test]
    fn ack_error_maps_errno_to_kind_with_context() {
        assert!(ack_result(&0i32.to_ne_bytes(), "op").is_ok());

        let eexist =
            ack_result(&(-libc::EEXIST).to_ne_bytes(), "create bridge \"br0\"").unwrap_err();
        assert_eq!(eexist.kind(), io::ErrorKind::AlreadyExists);
        assert!(eexist.to_string().contains("create bridge \"br0\""));

        let eperm = ack_result(&(-libc::EPERM).to_ne_bytes(), "create veth").unwrap_err();
        assert_eq!(eperm.kind(), io::ErrorKind::PermissionDenied);

        assert_eq!(
            ack_result(&[0u8; 2], "op").unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn malformed_buffers_error_instead_of_panicking() {
        // nlmsg_len beyond the buffer.
        let mut buf = raw_message(RTM_NEWLINK, 1, &[0u8; IFINFOMSG_LEN]);
        buf[0..4].copy_from_slice(&9999u32.to_ne_bytes());
        assert!(Messages::new(&buf).next().unwrap().is_err());

        // Attribute length smaller than its header.
        let mut payload = vec![0u8; IFINFOMSG_LEN];
        payload.extend_from_slice(&2u16.to_ne_bytes());
        payload.extend_from_slice(&IFLA_IFNAME.to_ne_bytes());
        assert_eq!(
            parse_link(&payload).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        // Truncated fixed-size struct.
        assert!(parse_link(&[0u8; 4]).is_err());
        assert!(parse_addr(&[0u8; 4]).is_err());
        assert!(parse_route(&[0u8; 4]).is_err());
    }

    #[test]
    fn rejects_invalid_interface_names() {
        assert!(validate_name("veth-ab12").is_ok());
        assert!(validate_name("").is_err());
        assert!(validate_name("0123456789abcdef").is_err()); // 16 bytes
        assert!(validate_name("a/b").is_err());
        assert!(validate_name("a\0b").is_err());
    }
}
