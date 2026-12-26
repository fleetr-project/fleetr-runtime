//! nftables NAT egress table, programmed via nfnetlink
//! (fleetr-runtime#39, design in fleetr `docs/cross-node-networking.md`).
//!
//! Raw `NETLINK_NETFILTER` messages over a libc socket: no `nft` /
//! `iptables` shell-outs (RULES.md #1) and no extra dependencies, the
//! same approach as [`crate::netlink`]. One table, `ip fleetr`, owned
//! outright by fleetr:
//!
//! - a `postrouting` NAT chain masquerading Pod-sourced traffic whose
//!   destination is outside both the Pod CIDR and the Service CIDR
//!   (Pod-to-Pod and cluster-IP traffic is never NATed), and
//! - a `forward` filter chain accepting established/related traffic,
//!   Pod-sourced traffic arriving from the bridge, and traffic to the
//!   Pod CIDR leaving via the bridge, so forwarded Pod traffic does
//!   not depend on the host FORWARD policy.
//!
//! With NAT disabled (`--no-nat-egress` on the agent) there is no NAT
//! chain, the Pod-sourced forward accept is scoped to Pod-to-Pod
//! destinations, and a final rule drops the rest of the Pod-sourced
//! traffic: an accept-only chain cannot isolate Pods on a host whose
//! FORWARD policy is ACCEPT.
//!
//! Reconciliation is an atomic whole-table replace (one nfnetlink
//! batch: delete the table if present, recreate it), so a restart can
//! never duplicate a rule and a changed CIDR cannot leave a stale rule
//! behind. The table is never removed on agent shutdown; adopted Pods
//! keep their egress. Removing it is an operator action on a drained
//! Node (`nft delete table ip fleetr`).
//!
//! The rule plan ([`nat_egress_plan`]) is pure and unit-tested without
//! privileges; only [`sync_nat_table`] touches the kernel.

use crate::{Ipv4Net, BRIDGE_NAME};

use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{FromRawFd, OwnedFd};

/// The nftables table fleetr owns outright (`ip fleetr`).
pub const TABLE_NAME: &str = "fleetr";

// nfnetlink / nftables constants from the kernel UAPI headers
// (linux/netfilter/nfnetlink.h, linux/netfilter/nf_tables.h,
// linux/netfilter.h, linux/netfilter/nf_conntrack_common.h). Defined
// locally like netlink.rs: stable ABI, libc coverage varies.
const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_CREATE: u16 = 0x0400;
const NLMSG_ERROR: u16 = 2;
/// `NFNL_MSG_BATCH_BEGIN` / `NFNL_MSG_BATCH_END` (`NLMSG_MIN_TYPE` + 0/1).
const NFNL_MSG_BATCH_BEGIN: u16 = 16;
const NFNL_MSG_BATCH_END: u16 = 17;
/// `NFNL_SUBSYS_NFTABLES`; message types are `(subsys << 8) | msg`.
const NFNL_SUBSYS_NFTABLES: u16 = 10;

const NFT_MSG_NEWTABLE: u16 = 0;
const NFT_MSG_GETTABLE: u16 = 1;
const NFT_MSG_DELTABLE: u16 = 2;
const NFT_MSG_NEWCHAIN: u16 = 3;
const NFT_MSG_NEWRULE: u16 = 6;

const NFTA_LIST_ELEM: u16 = 1;
const NFTA_TABLE_NAME: u16 = 1;
const NFTA_CHAIN_TABLE: u16 = 1;
const NFTA_CHAIN_NAME: u16 = 3;
const NFTA_CHAIN_HOOK: u16 = 4;
const NFTA_CHAIN_POLICY: u16 = 5;
const NFTA_CHAIN_TYPE: u16 = 7;
const NFTA_HOOK_HOOKNUM: u16 = 1;
const NFTA_HOOK_PRIORITY: u16 = 2;
const NFTA_RULE_TABLE: u16 = 1;
const NFTA_RULE_CHAIN: u16 = 2;
const NFTA_RULE_EXPRESSIONS: u16 = 4;
const NFTA_EXPR_NAME: u16 = 1;
const NFTA_EXPR_DATA: u16 = 2;
const NFTA_PAYLOAD_DREG: u16 = 1;
const NFTA_PAYLOAD_BASE: u16 = 2;
const NFTA_PAYLOAD_OFFSET: u16 = 3;
const NFTA_PAYLOAD_LEN: u16 = 4;
const NFTA_BITWISE_SREG: u16 = 1;
const NFTA_BITWISE_DREG: u16 = 2;
const NFTA_BITWISE_LEN: u16 = 3;
const NFTA_BITWISE_MASK: u16 = 4;
const NFTA_BITWISE_XOR: u16 = 5;
const NFTA_CMP_SREG: u16 = 1;
const NFTA_CMP_OP: u16 = 2;
const NFTA_CMP_DATA: u16 = 3;
const NFTA_META_DREG: u16 = 1;
const NFTA_META_KEY: u16 = 2;
const NFTA_CT_DREG: u16 = 1;
const NFTA_CT_KEY: u16 = 2;
const NFTA_IMMEDIATE_DREG: u16 = 1;
const NFTA_IMMEDIATE_DATA: u16 = 2;
const NFTA_DATA_VALUE: u16 = 1;
const NFTA_DATA_VERDICT: u16 = 2;
const NFTA_VERDICT_CODE: u16 = 1;

const NLA_F_NESTED: u16 = 0x8000;

const NFPROTO_IPV4: u8 = 2;
const NF_INET_FORWARD: u32 = 2;
const NF_INET_POST_ROUTING: u32 = 4;
const NF_DROP: i32 = 0;
const NF_ACCEPT: i32 = 1;
/// Chain priorities: `filter` = 0, `srcnat` = 100 (nftables named
/// priorities for the forward / postrouting hooks).
const PRIORITY_FILTER: i32 = 0;
const PRIORITY_SRCNAT: i32 = 100;

const NFT_REG_VERDICT: u32 = 0;
const NFT_REG_1: u32 = 1;
const NFT_PAYLOAD_NETWORK_HEADER: u32 = 1;
const NFT_CMP_EQ: u32 = 0;
const NFT_CMP_NEQ: u32 = 1;
const NFT_META_IIFNAME: u32 = 6;
const NFT_META_OIFNAME: u32 = 7;
const NFT_CT_STATE: u32 = 0;
/// `NF_CT_STATE_BIT(IP_CT_ESTABLISHED) | NF_CT_STATE_BIT(IP_CT_RELATED)`
/// = `(1 << 1) | (1 << 2)`.
const CT_STATE_ESTABLISHED_RELATED: u32 = 0b110;
/// Interface names in meta registers are fixed `IFNAMSIZ` bytes.
const IFNAMSIZ: usize = 16;
/// IPv4 header offsets of the source / destination addresses.
const IPV4_SADDR_OFFSET: u32 = 12;
const IPV4_DADDR_OFFSET: u32 = 16;

const NLMSGHDR_LEN: usize = 16;
/// `nfgenmsg`: family, version, res_id (big-endian).
const NFGENMSG_LEN: usize = 4;

/// One expression in a rule, in semantic form. The encoder expands
/// each variant to the payload/bitwise/cmp (or meta/ct/immediate/masq)
/// expression sequence the kernel expects.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Expr {
    /// `ip saddr|daddr [!=] <net>`: payload load, mask, compare.
    IpAddr {
        offset: u32,
        net: Ipv4Net,
        negated: bool,
    },
    /// `iifname|oifname "<name>"`: meta load, compare.
    IfName { key: u32, name: &'static str },
    /// `ct state established,related`.
    CtEstablishedRelated,
    /// Terminal `accept` / `drop` verdict.
    Verdict(i32),
    /// `masquerade`.
    Masquerade,
}

/// One base chain of the table and its rules, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ChainPlan {
    name: &'static str,
    chain_type: &'static str,
    hook: u32,
    priority: i32,
    rules: Vec<Vec<Expr>>,
}

/// The whole `ip fleetr` table for `pod_cidr` / `service_cidr`.
/// Pure: this is the rule construction the design requires to be
/// unit-tested unprivileged, directions included. In the host netns a
/// packet from a Pod *arrives* on the bridge (`iifname`) and a packet
/// to a local Pod *leaves* via it (`oifname`); the reverse spelling
/// accepts neither initial flow.
fn nat_egress_plan(pod_cidr: Ipv4Net, service_cidr: Ipv4Net, nat_enabled: bool) -> Vec<ChainPlan> {
    let saddr_pod = Expr::IpAddr {
        offset: IPV4_SADDR_OFFSET,
        net: pod_cidr,
        negated: false,
    };
    let daddr_pod = Expr::IpAddr {
        offset: IPV4_DADDR_OFFSET,
        net: pod_cidr,
        negated: false,
    };
    let iif_bridge = Expr::IfName {
        key: NFT_META_IIFNAME,
        name: BRIDGE_NAME,
    };
    let oif_bridge = Expr::IfName {
        key: NFT_META_OIFNAME,
        name: BRIDGE_NAME,
    };
    let accept = Expr::Verdict(NF_ACCEPT);

    let mut chains = Vec::new();
    if nat_enabled {
        chains.push(ChainPlan {
            name: "postrouting",
            chain_type: "nat",
            hook: NF_INET_POST_ROUTING,
            priority: PRIORITY_SRCNAT,
            rules: vec![vec![
                saddr_pod.clone(),
                // The exclusions are the point: Pod-to-Pod traffic
                // keeps the real client Pod IP, cluster-IP traffic is
                // delivered locally to the proxy and never NATed.
                Expr::IpAddr {
                    offset: IPV4_DADDR_OFFSET,
                    net: pod_cidr,
                    negated: true,
                },
                Expr::IpAddr {
                    offset: IPV4_DADDR_OFFSET,
                    net: service_cidr,
                    negated: true,
                },
                Expr::Masquerade,
            ]],
        });
    }
    let forward_rules = if nat_enabled {
        vec![
            vec![Expr::CtEstablishedRelated, accept.clone()],
            // Egress and cross-Node: Pod-sourced, arriving from the
            // bridge, leaving through some other interface.
            vec![iif_bridge, saddr_pod, accept.clone()],
            // Cross-Node delivery and NAT return after conntrack
            // translation: destined to the Pod CIDR, leaving via the
            // bridge.
            vec![oif_bridge, daddr_pod, accept],
        ]
    } else {
        vec![
            vec![Expr::CtEstablishedRelated, accept.clone()],
            // Isolation: only Pod-to-Pod Pod-sourced traffic forwards.
            vec![
                iif_bridge.clone(),
                saddr_pod.clone(),
                daddr_pod.clone(),
                accept.clone(),
            ],
            vec![oif_bridge, daddr_pod, accept],
            // The explicit drop is what isolates under a host FORWARD
            // policy of ACCEPT; a drop verdict in a base chain is
            // final regardless of other chains' accepts.
            vec![iif_bridge, saddr_pod, Expr::Verdict(NF_DROP)],
        ]
    };
    chains.push(ChainPlan {
        name: "forward",
        chain_type: "filter",
        hook: NF_INET_FORWARD,
        priority: PRIORITY_FILTER,
        rules: forward_rules,
    });
    chains
}

/// Replace the `ip fleetr` table with the plan for these CIDRs, in one
/// nfnetlink batch (delete-if-present + recreate, atomically).
/// Idempotent: calling it on every agent tick converges to the same
/// table with no duplicate rules. Needs `CAP_NET_ADMIN`; without it
/// the kernel error (e.g. `EPERM`) is returned with context.
pub fn sync_nat_table(
    pod_cidr: Ipv4Net,
    service_cidr: Ipv4Net,
    nat_enabled: bool,
) -> io::Result<()> {
    let op = format!(
        "sync nftables table ip {TABLE_NAME} (pod {pod_cidr}, service {service_cidr}, nat {})",
        if nat_enabled { "on" } else { "off" }
    );
    let mut sock = Socket::open(&op)?;
    // Whether the batch must delete the existing table first. The
    // check-then-batch race is benign: the agent is the table's only
    // writer, and a lost race surfaces as an error the next tick
    // retries, never a duplicated rule (the batch is atomic).
    let exists = sock.table_exists(&op)?;
    let plan = nat_egress_plan(pod_cidr, service_cidr, nat_enabled);
    let batch = build_batch(&plan, exists, &mut || sock.next_seq());
    sock.send_batch(&batch, &op)
}

/// Build the whole batch buffer: batch-begin, optional table delete,
/// table/chain/rule creates, batch-end with `NLM_F_ACK`. Pure apart
/// from the sequence numbers `next_seq` supplies, so tests can assert
/// the framing.
fn build_batch(
    plan: &[ChainPlan],
    delete_first: bool,
    next_seq: &mut impl FnMut() -> u32,
) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&batch_marker(
        NFNL_MSG_BATCH_BEGIN,
        NLM_F_REQUEST,
        next_seq(),
    ));
    if delete_first {
        buf.extend_from_slice(&table_msg(NFT_MSG_DELTABLE, NLM_F_REQUEST, next_seq()));
    }
    buf.extend_from_slice(&table_msg(
        NFT_MSG_NEWTABLE,
        NLM_F_REQUEST | NLM_F_CREATE,
        next_seq(),
    ));
    for chain in plan {
        buf.extend_from_slice(&chain_msg(chain, next_seq()));
        for rule in &chain.rules {
            buf.extend_from_slice(&rule_msg(chain.name, rule, next_seq()));
        }
    }
    buf.extend_from_slice(&batch_marker(
        NFNL_MSG_BATCH_END,
        NLM_F_REQUEST | NLM_F_ACK,
        next_seq(),
    ));
    buf
}

/// A batch begin/end marker: `nfgenmsg` with `res_id` naming the
/// nftables subsystem (big-endian, per nfnetlink).
fn batch_marker(msg_type: u16, flags: u16, seq: u32) -> Vec<u8> {
    let mut msg = Msg::new(msg_type, flags, seq);
    msg.push_nfgenmsg(0, NFNL_SUBSYS_NFTABLES);
    msg.finish()
}

fn table_msg(msg: u16, flags: u16, seq: u32) -> Vec<u8> {
    let mut m = Msg::new((NFNL_SUBSYS_NFTABLES << 8) | msg, flags, seq);
    m.push_nfgenmsg(NFPROTO_IPV4, 0);
    m.attr_str(NFTA_TABLE_NAME, TABLE_NAME);
    m.finish()
}

fn chain_msg(chain: &ChainPlan, seq: u32) -> Vec<u8> {
    let mut m = Msg::new(
        (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWCHAIN,
        NLM_F_REQUEST | NLM_F_CREATE,
        seq,
    );
    m.push_nfgenmsg(NFPROTO_IPV4, 0);
    m.attr_str(NFTA_CHAIN_TABLE, TABLE_NAME);
    m.attr_str(NFTA_CHAIN_NAME, chain.name);
    let hook = m.nested_start(NFTA_CHAIN_HOOK);
    m.attr_be32(NFTA_HOOK_HOOKNUM, chain.hook);
    m.attr_be32(NFTA_HOOK_PRIORITY, chain.priority as u32);
    m.nested_end(hook);
    m.attr_str(NFTA_CHAIN_TYPE, chain.chain_type);
    m.attr_be32(NFTA_CHAIN_POLICY, NF_ACCEPT as u32);
    m.finish()
}

fn rule_msg(chain_name: &str, rule: &[Expr], seq: u32) -> Vec<u8> {
    let mut m = Msg::new(
        (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWRULE,
        NLM_F_REQUEST | NLM_F_CREATE,
        seq,
    );
    m.push_nfgenmsg(NFPROTO_IPV4, 0);
    m.attr_str(NFTA_RULE_TABLE, TABLE_NAME);
    m.attr_str(NFTA_RULE_CHAIN, chain_name);
    let exprs = m.nested_start(NFTA_RULE_EXPRESSIONS);
    for expr in rule {
        encode_expr(&mut m, expr);
    }
    m.nested_end(exprs);
    m.finish()
}

/// Append one semantic expression as its kernel expression sequence,
/// each a `NFTA_LIST_ELEM` of `{NFTA_EXPR_NAME, NFTA_EXPR_DATA}`.
fn encode_expr(m: &mut Msg, expr: &Expr) {
    match expr {
        Expr::IpAddr {
            offset,
            net,
            negated,
        } => {
            // payload load reg1 = network header [offset..offset+4]
            expr_elem(m, "payload", |d| {
                d.attr_be32(NFTA_PAYLOAD_DREG, NFT_REG_1);
                d.attr_be32(NFTA_PAYLOAD_BASE, NFT_PAYLOAD_NETWORK_HEADER);
                d.attr_be32(NFTA_PAYLOAD_OFFSET, *offset);
                d.attr_be32(NFTA_PAYLOAD_LEN, 4);
            });
            // bitwise reg1 &= mask (address bytes in network order,
            // matching the payload load)
            let mask = mask_octets(net.prefix_len);
            expr_elem(m, "bitwise", |d| {
                d.attr_be32(NFTA_BITWISE_SREG, NFT_REG_1);
                d.attr_be32(NFTA_BITWISE_DREG, NFT_REG_1);
                d.attr_be32(NFTA_BITWISE_LEN, 4);
                let mask_attr = d.nested_start(NFTA_BITWISE_MASK);
                d.attr(NFTA_DATA_VALUE, &mask);
                d.nested_end(mask_attr);
                let xor_attr = d.nested_start(NFTA_BITWISE_XOR);
                d.attr(NFTA_DATA_VALUE, &[0, 0, 0, 0]);
                d.nested_end(xor_attr);
            });
            // cmp reg1 ==|!= network address
            expr_elem(m, "cmp", |d| {
                d.attr_be32(NFTA_CMP_SREG, NFT_REG_1);
                d.attr_be32(NFTA_CMP_OP, if *negated { NFT_CMP_NEQ } else { NFT_CMP_EQ });
                let data = d.nested_start(NFTA_CMP_DATA);
                d.attr(NFTA_DATA_VALUE, &net.network().octets());
                d.nested_end(data);
            });
        }
        Expr::IfName { key, name } => {
            expr_elem(m, "meta", |d| {
                d.attr_be32(NFTA_META_DREG, NFT_REG_1);
                d.attr_be32(NFTA_META_KEY, *key);
            });
            // The meta register holds the name in a fixed IFNAMSIZ
            // field, zero-padded; the compare must cover all of it or
            // a longer interface name with this prefix would match.
            let mut padded = [0u8; IFNAMSIZ];
            padded[..name.len()].copy_from_slice(name.as_bytes());
            expr_elem(m, "cmp", |d| {
                d.attr_be32(NFTA_CMP_SREG, NFT_REG_1);
                d.attr_be32(NFTA_CMP_OP, NFT_CMP_EQ);
                let data = d.nested_start(NFTA_CMP_DATA);
                d.attr(NFTA_DATA_VALUE, &padded);
                d.nested_end(data);
            });
        }
        Expr::CtEstablishedRelated => {
            expr_elem(m, "ct", |d| {
                d.attr_be32(NFTA_CT_DREG, NFT_REG_1);
                d.attr_be32(NFTA_CT_KEY, NFT_CT_STATE);
            });
            // reg1 &= established|related; cmp != 0. The ct register
            // is a host-endian u32, unlike the payload bytes above.
            expr_elem(m, "bitwise", |d| {
                d.attr_be32(NFTA_BITWISE_SREG, NFT_REG_1);
                d.attr_be32(NFTA_BITWISE_DREG, NFT_REG_1);
                d.attr_be32(NFTA_BITWISE_LEN, 4);
                let mask_attr = d.nested_start(NFTA_BITWISE_MASK);
                d.attr(NFTA_DATA_VALUE, &CT_STATE_ESTABLISHED_RELATED.to_ne_bytes());
                d.nested_end(mask_attr);
                let xor_attr = d.nested_start(NFTA_BITWISE_XOR);
                d.attr(NFTA_DATA_VALUE, &0u32.to_ne_bytes());
                d.nested_end(xor_attr);
            });
            expr_elem(m, "cmp", |d| {
                d.attr_be32(NFTA_CMP_SREG, NFT_REG_1);
                d.attr_be32(NFTA_CMP_OP, NFT_CMP_NEQ);
                let data = d.nested_start(NFTA_CMP_DATA);
                d.attr(NFTA_DATA_VALUE, &0u32.to_ne_bytes());
                d.nested_end(data);
            });
        }
        Expr::Verdict(code) => {
            expr_elem(m, "immediate", |d| {
                d.attr_be32(NFTA_IMMEDIATE_DREG, NFT_REG_VERDICT);
                let data = d.nested_start(NFTA_IMMEDIATE_DATA);
                let verdict = d.nested_start(NFTA_DATA_VERDICT);
                d.attr_be32(NFTA_VERDICT_CODE, *code as u32);
                d.nested_end(verdict);
                d.nested_end(data);
            });
        }
        Expr::Masquerade => {
            // No flags, no port range: source becomes the egress
            // interface's address, conntrack carries the return path.
            expr_elem(m, "masq", |_| {});
        }
    }
}

fn expr_elem(m: &mut Msg, name: &str, data: impl FnOnce(&mut Msg)) {
    let elem = m.nested_start(NFTA_LIST_ELEM);
    m.attr_str(NFTA_EXPR_NAME, name);
    let data_attr = m.nested_start(NFTA_EXPR_DATA);
    data(m);
    m.nested_end(data_attr);
    m.nested_end(elem);
}

fn mask_octets(prefix_len: u8) -> [u8; 4] {
    let mask = if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - prefix_len)
    };
    Ipv4Addr::from(mask).octets()
}

// ---------------------------------------------------------------------------
// Message building (same framing as netlink.rs, nfgenmsg instead of the
// rtnetlink family structs)
// ---------------------------------------------------------------------------

struct Msg {
    buf: Vec<u8>,
}

impl Msg {
    fn new(msg_type: u16, flags: u16, seq: u32) -> Self {
        let mut buf = vec![0u8; NLMSGHDR_LEN];
        buf[4..6].copy_from_slice(&msg_type.to_ne_bytes());
        buf[6..8].copy_from_slice(&flags.to_ne_bytes());
        buf[8..12].copy_from_slice(&seq.to_ne_bytes());
        Msg { buf }
    }

    fn push_nfgenmsg(&mut self, family: u8, res_id: u16) {
        let start = self.buf.len();
        self.buf.resize(start + NFGENMSG_LEN, 0);
        self.buf[start] = family;
        // version (NFNETLINK_V0) stays 0; res_id is big-endian.
        self.buf[start + 2..start + 4].copy_from_slice(&res_id.to_be_bytes());
    }

    fn attr(&mut self, attr_type: u16, payload: &[u8]) {
        let len = 4 + payload.len();
        self.buf.extend_from_slice(&(len as u16).to_ne_bytes());
        self.buf.extend_from_slice(&attr_type.to_ne_bytes());
        self.buf.extend_from_slice(payload);
        let padding = align4(len) - len;
        self.buf.resize(self.buf.len() + padding, 0);
    }

    fn attr_str(&mut self, attr_type: u16, value: &str) {
        let mut payload = value.as_bytes().to_vec();
        payload.push(0);
        self.attr(attr_type, &payload);
    }

    /// A u32 nftables attribute. Unlike rtnetlink, nftables UAPI
    /// attributes are big-endian: the kernel reads them with
    /// `nla_get_be32` / `ntohl` (hook numbers, registers, keys,
    /// verdict codes, ...). Writing native-endian here byte-swaps
    /// every value on little-endian hosts and the kernel rejects
    /// the batch with `EOPNOTSUPP` (fleetr-runtime#44).
    fn attr_be32(&mut self, attr_type: u16, value: u32) {
        self.attr(attr_type, &value.to_be_bytes());
    }

    fn nested_start(&mut self, attr_type: u16) -> usize {
        let offset = self.buf.len();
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

/// One `NETLINK_NETFILTER` socket.
struct Socket {
    fd: OwnedFd,
    seq: u32,
}

impl Socket {
    fn open(op: &str) -> io::Result<Self> {
        // SAFETY: socket(2) with constant arguments; the returned fd
        // is checked and immediately owned by OwnedFd.
        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_NETFILTER,
            )
        };
        if raw < 0 {
            return Err(with_context(op, io::Error::last_os_error()));
        }
        // SAFETY: raw is a fresh, valid fd owned by nobody else.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let sock = Socket { fd, seq: 0 };
        let addr = SockaddrNl {
            nl_family: libc::AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: 0,
            nl_groups: 0,
        };
        // SAFETY: addr is a live SockaddrNl (kernel sockaddr_nl
        // layout) and the length matches its size.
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
        // SAFETY: timeout is a live timeval and the length matches.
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
            // SAFETY: msg is a live slice; pointer/length describe it
            // exactly, flags 0 (kernel is the peer).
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
                    format!("{op}: short nfnetlink send ({sent} of {} bytes)", msg.len()),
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
            // SAFETY: buf is a live mutable slice; pointer/length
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
                    format!("{op}: nfnetlink socket closed by kernel"),
                ));
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(with_context(op, err));
            }
        }
    }

    /// `NFT_MSG_GETTABLE` for `ip fleetr`: a table message means it
    /// exists, `ENOENT` means it does not, anything else is an error.
    fn table_exists(&mut self, op: &str) -> io::Result<bool> {
        let seq = self.next_seq();
        let mut m = Msg::new(
            (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_GETTABLE,
            NLM_F_REQUEST,
            seq,
        );
        m.push_nfgenmsg(NFPROTO_IPV4, 0);
        m.attr_str(NFTA_TABLE_NAME, TABLE_NAME);
        self.send(&m.finish(), op)?;
        let mut buf = vec![0u8; 8192];
        loop {
            let n = self.recv(&mut buf, op)?;
            for message in Messages::new(&buf[..n]) {
                let message = message?;
                if message.seq != seq {
                    continue;
                }
                match message.msg_type {
                    t if t == (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWTABLE => return Ok(true),
                    NLMSG_ERROR => {
                        return match ack_errno(message.payload)? {
                            0 => Ok(true),
                            e if e == libc::ENOENT => Ok(false),
                            e => Err(errno_error(op, e)),
                        }
                    }
                    _ => continue,
                }
            }
        }
    }

    /// Send the batch and wait for the batch-end ACK. An error ACK for
    /// any message in the batch aborts it in the kernel (nothing is
    /// applied) and is returned here; the previous table, if any,
    /// stays in place.
    fn send_batch(&mut self, batch: &[u8], op: &str) -> io::Result<()> {
        let end_seq = self.seq;
        self.send(batch, op)?;
        let mut buf = vec![0u8; 8192];
        loop {
            let n = self.recv(&mut buf, op)?;
            for message in Messages::new(&buf[..n]) {
                let message = message?;
                if message.msg_type != NLMSG_ERROR {
                    continue;
                }
                match ack_errno(message.payload)? {
                    0 if message.seq == end_seq => return Ok(()),
                    0 => continue,
                    e => return Err(errno_error(op, e)),
                }
            }
        }
    }
}

/// The errno of an `NLMSG_ERROR` payload (`nlmsgerr`): 0 is a plain
/// ACK, a negative error field is `-errno`.
fn ack_errno(payload: &[u8]) -> io::Result<i32> {
    if payload.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed nfnetlink message: NLMSG_ERROR payload shorter than nlmsgerr",
        ));
    }
    let error = i32::from_ne_bytes(payload[..4].try_into().expect("4 bytes"));
    Ok(error.abs())
}

fn with_context(op: &str, err: io::Error) -> io::Error {
    io::Error::new(err.kind(), format!("{op}: {err}"))
}

fn errno_error(op: &str, errno: i32) -> io::Error {
    with_context(op, io::Error::from_raw_os_error(errno))
}

/// One `nlmsghdr` plus its payload, borrowed from a receive buffer.
struct Message<'a> {
    msg_type: u16,
    seq: u32,
    payload: &'a [u8],
}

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
            if self.buf.iter().all(|&b| b == 0) {
                self.buf = &[];
                return None;
            }
            self.buf = &[];
            return Some(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed nfnetlink message: partial nlmsghdr at end of buffer",
            )));
        }
        let len = u32::from_ne_bytes(self.buf[..4].try_into().expect("4 bytes")) as usize;
        if len < NLMSGHDR_LEN || len > self.buf.len() {
            self.buf = &[];
            return Some(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed nfnetlink message: nlmsg_len out of bounds",
            )));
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

#[cfg(test)]
mod tests {
    use super::*;

    fn pod() -> Ipv4Net {
        "10.244.0.0/16".parse().unwrap()
    }
    fn svc() -> Ipv4Net {
        "10.96.0.0/16".parse().unwrap()
    }

    #[test]
    fn nat_plan_masquerades_only_outside_pod_and_service_cidrs() {
        let plan = nat_egress_plan(pod(), svc(), true);
        assert_eq!(plan.len(), 2);
        let post = &plan[0];
        assert_eq!(post.name, "postrouting");
        assert_eq!(post.chain_type, "nat");
        assert_eq!(post.hook, NF_INET_POST_ROUTING);
        assert_eq!(post.priority, PRIORITY_SRCNAT);
        // Exactly one masquerade rule, and it must exclude both the
        // Pod CIDR (real Pod source IP cross-Node) and the Service
        // CIDR (local proxy delivery). A plan that NATs either fails
        // here, not only in the privileged test.
        assert_eq!(
            post.rules,
            vec![vec![
                Expr::IpAddr {
                    offset: IPV4_SADDR_OFFSET,
                    net: pod(),
                    negated: false
                },
                Expr::IpAddr {
                    offset: IPV4_DADDR_OFFSET,
                    net: pod(),
                    negated: true
                },
                Expr::IpAddr {
                    offset: IPV4_DADDR_OFFSET,
                    net: svc(),
                    negated: true
                },
                Expr::Masquerade,
            ]]
        );
    }

    #[test]
    fn nat_plan_forward_accepts_established_bridge_out_and_bridge_in() {
        let plan = nat_egress_plan(pod(), svc(), true);
        let fwd = &plan[1];
        assert_eq!(fwd.name, "forward");
        assert_eq!(fwd.chain_type, "filter");
        assert_eq!(fwd.hook, NF_INET_FORWARD);
        // Directions are the trap the design calls out: from a Pod
        // arrives on the bridge (iifname), to a Pod leaves via it
        // (oifname). Swapping them must fail this test.
        assert_eq!(
            fwd.rules,
            vec![
                vec![Expr::CtEstablishedRelated, Expr::Verdict(NF_ACCEPT)],
                vec![
                    Expr::IfName {
                        key: NFT_META_IIFNAME,
                        name: BRIDGE_NAME
                    },
                    Expr::IpAddr {
                        offset: IPV4_SADDR_OFFSET,
                        net: pod(),
                        negated: false
                    },
                    Expr::Verdict(NF_ACCEPT),
                ],
                vec![
                    Expr::IfName {
                        key: NFT_META_OIFNAME,
                        name: BRIDGE_NAME
                    },
                    Expr::IpAddr {
                        offset: IPV4_DADDR_OFFSET,
                        net: pod(),
                        negated: false
                    },
                    Expr::Verdict(NF_ACCEPT),
                ],
            ]
        );
    }

    #[test]
    fn no_nat_plan_scopes_accept_to_pod_to_pod_and_drops_the_rest() {
        let plan = nat_egress_plan(pod(), svc(), false);
        // No NAT chain at all.
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].name, "forward");
        let rules = &plan[0].rules;
        assert_eq!(rules.len(), 4);
        // Pod-sourced accept requires a Pod destination...
        assert!(rules[1].contains(&Expr::IpAddr {
            offset: IPV4_DADDR_OFFSET,
            net: pod(),
            negated: false
        }));
        // ...and the final rule drops remaining Pod-sourced traffic
        // from the bridge, which is what isolates Pods under a host
        // FORWARD policy of ACCEPT. No masquerade anywhere.
        assert_eq!(
            rules[3],
            vec![
                Expr::IfName {
                    key: NFT_META_IIFNAME,
                    name: BRIDGE_NAME
                },
                Expr::IpAddr {
                    offset: IPV4_SADDR_OFFSET,
                    net: pod(),
                    negated: false
                },
                Expr::Verdict(NF_DROP),
            ]
        );
        assert!(!rules.iter().flatten().any(|e| *e == Expr::Masquerade));
    }

    /// Split a batch buffer into (type, flags, seq, payload) messages
    /// independently of the encoder's own framing helpers.
    fn split_batch(buf: &[u8]) -> Vec<(u16, u16, u32, Vec<u8>)> {
        let mut out = Vec::new();
        let mut rest = buf;
        while !rest.is_empty() {
            let len = u32::from_ne_bytes(rest[..4].try_into().unwrap()) as usize;
            assert!(len >= NLMSGHDR_LEN && len <= rest.len(), "bad nlmsg_len");
            let msg_type = u16::from_ne_bytes(rest[4..6].try_into().unwrap());
            let flags = u16::from_ne_bytes(rest[6..8].try_into().unwrap());
            let seq = u32::from_ne_bytes(rest[8..12].try_into().unwrap());
            out.push((msg_type, flags, seq, rest[NLMSGHDR_LEN..len].to_vec()));
            rest = &rest[align4(len).min(rest.len())..];
        }
        out
    }

    #[test]
    fn batch_is_delete_then_recreate_between_markers() {
        let plan = nat_egress_plan(pod(), svc(), true);
        let mut seq = 0;
        let batch = build_batch(&plan, true, &mut || {
            seq += 1;
            seq
        });
        let msgs = split_batch(&batch);
        let types: Vec<u16> = msgs.iter().map(|m| m.0).collect();
        let sub = NFNL_SUBSYS_NFTABLES << 8;
        assert_eq!(
            types,
            vec![
                NFNL_MSG_BATCH_BEGIN,
                sub | NFT_MSG_DELTABLE,
                sub | NFT_MSG_NEWTABLE,
                sub | NFT_MSG_NEWCHAIN, // postrouting
                sub | NFT_MSG_NEWRULE,  // masquerade
                sub | NFT_MSG_NEWCHAIN, // forward
                sub | NFT_MSG_NEWRULE,  // established/related
                sub | NFT_MSG_NEWRULE,  // iifname accept
                sub | NFT_MSG_NEWRULE,  // oifname accept
                NFNL_MSG_BATCH_END,
            ]
        );
        // Sequence numbers strictly increase; only batch-end asks for
        // the ACK the sender waits on.
        assert!(msgs.windows(2).all(|w| w[0].2 < w[1].2));
        assert_eq!(msgs.last().unwrap().1, NLM_F_REQUEST | NLM_F_ACK);
        // Batch markers name the nftables subsystem in res_id
        // (big-endian nfgenmsg bytes 2..4 of the payload).
        for marker in [&msgs[0], msgs.last().unwrap()] {
            assert_eq!(&marker.3[2..4], &NFNL_SUBSYS_NFTABLES.to_be_bytes());
        }
        // Creates carry NLM_F_CREATE; the delete does not.
        assert_eq!(msgs[1].1 & NLM_F_CREATE, 0);
        assert!(msgs[2..msgs.len() - 1]
            .iter()
            .all(|m| m.1 & NLM_F_CREATE != 0));

        // Without an existing table there is no delete: the first
        // install on a fresh Node must not fail on a missing table.
        let mut seq = 0;
        let batch = build_batch(&plan, false, &mut || {
            seq += 1;
            seq
        });
        let types: Vec<u16> = split_batch(&batch).iter().map(|m| m.0).collect();
        assert!(!types.contains(&(sub | NFT_MSG_DELTABLE)));
        assert_eq!(types[1], sub | NFT_MSG_NEWTABLE);
    }

    /// Parse one level of netlink attributes into (type, payload),
    /// stripping the nested flag, independently of the encoder.
    fn parse_attrs(mut buf: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let mut out = Vec::new();
        while buf.len() >= 4 {
            let len = u16::from_ne_bytes(buf[..2].try_into().unwrap()) as usize;
            assert!(len >= 4 && len <= buf.len(), "bad attr len");
            let attr_type = u16::from_ne_bytes(buf[2..4].try_into().unwrap()) & !NLA_F_NESTED;
            out.push((attr_type, buf[4..len].to_vec()));
            buf = &buf[align4(len).min(buf.len())..];
        }
        out
    }

    fn attr(attrs: &[(u16, Vec<u8>)], attr_type: u16) -> &[u8] {
        &attrs
            .iter()
            .find(|(t, _)| *t == attr_type)
            .unwrap_or_else(|| panic!("attr {attr_type} missing"))
            .1
    }

    #[test]
    fn u32_attributes_are_big_endian() {
        // fleetr-runtime#44: nftables UAPI u32 attributes are
        // big-endian (the kernel ntohl()s them). Native-endian
        // encoding byte-swapped hooknum/register/key values and the
        // kernel rejected the whole batch with EOPNOTSUPP in the
        // privileged dispatch, while every pure plan test passed.
        let plan = nat_egress_plan(pod(), svc(), true);
        let mut seq = 0;
        let batch = build_batch(&plan, false, &mut || {
            seq += 1;
            seq
        });
        let msgs = split_batch(&batch);
        // begin, table, postrouting chain, masquerade rule, ...
        let chain_attrs = parse_attrs(&msgs[2].3[NFGENMSG_LEN..]);
        let hook_attrs = parse_attrs(attr(&chain_attrs, NFTA_CHAIN_HOOK));
        assert_eq!(
            attr(&hook_attrs, NFTA_HOOK_HOOKNUM),
            NF_INET_POST_ROUTING.to_be_bytes()
        );
        assert_eq!(
            attr(&hook_attrs, NFTA_HOOK_PRIORITY),
            PRIORITY_SRCNAT.to_be_bytes()
        );
        assert_eq!(
            attr(&chain_attrs, NFTA_CHAIN_POLICY),
            NF_ACCEPT.to_be_bytes()
        );
        // First expression of the masquerade rule is the payload
        // load of the source address: dreg/base/offset/len be32.
        let rule_attrs = parse_attrs(&msgs[3].3[NFGENMSG_LEN..]);
        let exprs = parse_attrs(attr(&rule_attrs, NFTA_RULE_EXPRESSIONS));
        let first = parse_attrs(&exprs[0].1);
        assert_eq!(attr(&first, NFTA_EXPR_NAME), b"payload\0");
        let data = parse_attrs(attr(&first, NFTA_EXPR_DATA));
        assert_eq!(attr(&data, NFTA_PAYLOAD_DREG), NFT_REG_1.to_be_bytes());
        assert_eq!(
            attr(&data, NFTA_PAYLOAD_OFFSET),
            IPV4_SADDR_OFFSET.to_be_bytes()
        );
    }

    #[test]
    fn mask_octets_match_prefix_lengths() {
        assert_eq!(mask_octets(0), [0, 0, 0, 0]);
        assert_eq!(mask_octets(16), [255, 255, 0, 0]);
        assert_eq!(mask_octets(24), [255, 255, 255, 0]);
        assert_eq!(mask_octets(32), [255, 255, 255, 255]);
    }

    #[test]
    fn ack_errno_maps_kernel_errors() {
        assert_eq!(ack_errno(&0i32.to_ne_bytes()).unwrap(), 0);
        assert_eq!(
            ack_errno(&(-libc::EPERM).to_ne_bytes()).unwrap(),
            libc::EPERM
        );
        assert_eq!(
            ack_errno(&[0u8; 2]).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
