//! Agent-local Pod IP allocation (fleetr-runtime#29, design in fleetr
//! `docs/networking.md`).
//!
//! The allocated set is derived, never stored separately: it is the Pod
//! IPs in the container records on disk (see
//! `Runtime::record_allocations`) plus the agent's in-memory reservations
//! for Pods it has allocated but not yet started. One IP per Pod: a Pod's
//! containers all record the same `pod_ip`, so allocation dedupes by
//! Pod. A record is retained (and its IP with it) until the container is
//! removed, live or exited, so an IP is never reissued while a record
//! still claims it. Corruption — conflicting IPs inside one Pod, one IP
//! claimed by two Pods, an IP outside the Node slice, an unreadable
//! record — fails allocation visibly instead of being guessed around.
//!
//! This module is pure and portable, compiled on every platform: the
//! agent's allocation logic must not need the Linux syscall boundary.

use crate::Ipv4Net;

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

/// One container record's claim on a Pod IP, as rescanned from the
/// runtime state dir by `Runtime::record_allocations`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordAllocation {
    /// Container id (the record directory name).
    pub id: String,
    /// Effective Pod: `Spec::pod` when set, else the container id.
    pub pod: String,
    /// Container name within the Pod, when recorded.
    pub container: Option<String>,
    /// The Pod IP this record claims; `None` (host networking) reserves
    /// nothing.
    pub pod_ip: Option<Ipv4Addr>,
    /// Whether the recorded process is still alive (pid + start-time
    /// identity, non-zombie). Dead records still reserve their IP until
    /// the record is removed, so this is informational for allocation.
    pub live: bool,
}

/// Why allocation cannot proceed. Every variant is operator-visible:
/// allocation never falls back to reissuing an address it cannot prove
/// is free.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpamError {
    /// No usable address is left in the Node slice.
    Exhausted { slice: Ipv4Net },
    /// One Pod's records claim differing IPs: record corruption.
    ConflictingPodIps { pod: String, ips: Vec<Ipv4Addr> },
    /// One IP is claimed by more than one Pod.
    DuplicateIp { ip: Ipv4Addr, pods: Vec<String> },
    /// A Pod's IP is not a usable address in the slice: outside it
    /// (e.g. the slice changed under existing records), or the
    /// network/gateway/broadcast address.
    IpOutsideSlice {
        pod: String,
        ip: Ipv4Addr,
        slice: Ipv4Net,
    },
    /// A container record cannot be read or is internally inconsistent.
    /// Allocation stays blocked until an operator removes it.
    CorruptRecord { id: String, reason: String },
}

impl std::fmt::Display for IpamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IpamError::Exhausted { slice } => write!(
                f,
                "Pod IP slice {slice} is exhausted: no free address for a new Pod"
            ),
            IpamError::ConflictingPodIps { pod, ips } => {
                let ips: Vec<String> = ips.iter().map(Ipv4Addr::to_string).collect();
                write!(
                    f,
                    "Pod {pod:?} has conflicting Pod IPs ({}) in its container records",
                    ips.join(", ")
                )
            }
            IpamError::DuplicateIp { ip, pods } => {
                let pods: Vec<String> = pods.iter().map(|p| format!("{p:?}")).collect();
                write!(
                    f,
                    "Pod IP {ip} is allocated to multiple Pods ({})",
                    pods.join(", ")
                )
            }
            IpamError::IpOutsideSlice { pod, ip, slice } => write!(
                f,
                "Pod {pod:?} has Pod IP {ip}, which is not a usable address in slice {slice} \
                 (outside the slice, or its network, gateway or broadcast address)"
            ),
            IpamError::CorruptRecord { id, reason } => write!(
                f,
                "corrupt container record {id:?}: {reason}; \
                 remove the record directory to unblock Pod IP allocation"
            ),
        }
    }
}

impl std::error::Error for IpamError {}

/// The allocated set from container records: Pod -> Pod IP, deduped by
/// Pod (every container of a Pod records the same IP). Records with no
/// Pod IP reserve nothing; live and exited records reserve alike, until
/// the record is removed. Differing IPs within one Pod and one IP
/// claimed by two Pods are corruption and fail visibly.
pub fn allocated(records: &[RecordAllocation]) -> Result<BTreeMap<String, Ipv4Addr>, IpamError> {
    let mut by_pod: BTreeMap<&str, BTreeSet<Ipv4Addr>> = BTreeMap::new();
    for record in records {
        if let Some(ip) = record.pod_ip {
            by_pod.entry(&record.pod).or_default().insert(ip);
        }
    }
    let mut out = BTreeMap::new();
    for (pod, ips) in by_pod {
        if ips.len() > 1 {
            return Err(IpamError::ConflictingPodIps {
                pod: pod.to_string(),
                ips: ips.into_iter().collect(),
            });
        }
        out.insert(pod.to_string(), ips.into_iter().next().expect("non-empty"));
    }
    check_duplicates(out.iter().map(|(pod, ip)| (pod.as_str(), *ip)))?;
    Ok(out)
}

/// `DuplicateIp` if one IP is held by two different Pods among
/// `(pod, ip)` pairs. Deterministic: the lowest duplicated IP, its Pods
/// sorted.
fn check_duplicates<'a>(pairs: impl Iterator<Item = (&'a str, Ipv4Addr)>) -> Result<(), IpamError> {
    let mut by_ip: BTreeMap<Ipv4Addr, BTreeSet<&str>> = BTreeMap::new();
    for (pod, ip) in pairs {
        by_ip.entry(ip).or_default().insert(pod);
    }
    for (ip, pods) in by_ip {
        if pods.len() > 1 {
            return Err(IpamError::DuplicateIp {
                ip,
                pods: pods.into_iter().map(str::to_string).collect(),
            });
        }
    }
    Ok(())
}

/// The IP for `pod` in `slice`: its retained address when it already
/// holds one (in `allocated` from records, or in the agent's in-memory
/// `reservations`), else the lowest free usable address. The network,
/// gateway and broadcast addresses are reserved and never issued.
///
/// Every held address is validated first: an allocated or reserved IP
/// outside `slice` (the slice changed under existing Pods) or held by
/// two Pods fails visibly, as does a retained address that is the
/// network, gateway or broadcast address. No free address is
/// [`IpamError::Exhausted`], naming the slice.
pub fn lowest_free(
    slice: Ipv4Net,
    gateway: Ipv4Addr,
    allocated: &BTreeMap<String, Ipv4Addr>,
    reservations: &BTreeMap<String, Ipv4Addr>,
    pod: &str,
) -> Result<Ipv4Addr, IpamError> {
    // The same Pod holding differing addresses in records vs
    // reservations is the conflicting-IPs corruption, not a choice.
    if let (Some(&recorded), Some(&reserved)) = (allocated.get(pod), reservations.get(pod)) {
        if recorded != reserved {
            let mut ips = vec![recorded, reserved];
            ips.sort();
            return Err(IpamError::ConflictingPodIps {
                pod: pod.to_string(),
                ips,
            });
        }
    }
    check_duplicates(
        allocated
            .iter()
            .chain(reservations.iter())
            .map(|(pod, ip)| (pod.as_str(), *ip)),
    )?;
    // Validate every held address, retained or not: an address outside
    // the slice means the slice changed under live records, which the
    // agent must surface rather than allocate around. Sorted by Pod so
    // the reported Pod is deterministic.
    let mut held: Vec<(&str, Ipv4Addr)> = allocated
        .iter()
        .chain(reservations.iter())
        .map(|(pod, ip)| (pod.as_str(), *ip))
        .collect();
    held.sort();
    held.dedup();
    for (holder, ip) in &held {
        if slice.prefix_len > 32 || !slice.contains(*ip) {
            return Err(IpamError::IpOutsideSlice {
                pod: holder.to_string(),
                ip: *ip,
                slice,
            });
        }
    }
    if let Some(&ip) = allocated.get(pod).or_else(|| reservations.get(pod)) {
        // Retained: usable only if it is not a reserved address. (The
        // duplicate check above already refused another Pod holding it.)
        if ip == slice.network() || ip == gateway || ip == slice.broadcast() {
            return Err(IpamError::IpOutsideSlice {
                pod: pod.to_string(),
                ip,
                slice,
            });
        }
        return Ok(ip);
    }
    // Lowest usable address: above the network address, below the
    // broadcast, skipping the gateway and every held address. A /31,
    // /32 or wider-than-IPv4 prefix has no usable address.
    if slice.prefix_len > 30 {
        return Err(IpamError::Exhausted { slice });
    }
    let used: BTreeSet<u64> = held
        .iter()
        .map(|(_, ip)| u64::from(u32::from(*ip)))
        .chain([u64::from(u32::from(gateway))])
        .collect();
    let broadcast = u64::from(u32::from(slice.broadcast()));
    let mut candidate = u64::from(u32::from(slice.network())) + 1;
    for &taken in used.range(candidate..broadcast) {
        if taken == candidate {
            candidate += 1;
        } else {
            break;
        }
    }
    if candidate >= broadcast {
        return Err(IpamError::Exhausted { slice });
    }
    Ok(Ipv4Addr::from(candidate as u32))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    fn slice() -> Ipv4Net {
        "10.244.3.0/24".parse().unwrap()
    }

    fn gateway() -> Ipv4Addr {
        ip("10.244.3.1")
    }

    fn record(id: &str, pod: &str, pod_ip: Option<&str>, live: bool) -> RecordAllocation {
        RecordAllocation {
            id: id.to_string(),
            pod: pod.to_string(),
            container: None,
            pod_ip: pod_ip.map(ip),
            live,
        }
    }

    fn map(pairs: &[(&str, &str)]) -> BTreeMap<String, Ipv4Addr> {
        pairs.iter().map(|(p, a)| (p.to_string(), ip(a))).collect()
    }

    #[test]
    fn allocated_dedupes_by_pod_and_ignores_host_records() {
        let records = vec![
            record("web.main", "web", Some("10.244.3.2"), true),
            record("web.side", "web", Some("10.244.3.2"), true),
            record("db.main", "db", Some("10.244.3.3"), false),
            record("hosty.main", "hosty", None, true),
        ];
        assert_eq!(
            allocated(&records).unwrap(),
            map(&[("web", "10.244.3.2"), ("db", "10.244.3.3")])
        );
        assert_eq!(allocated(&[]).unwrap(), BTreeMap::new());
    }

    #[test]
    fn allocated_rejects_conflicting_ips_within_a_pod() {
        let records = vec![
            record("web.main", "web", Some("10.244.3.2"), true),
            record("web.side", "web", Some("10.244.3.9"), true),
        ];
        let err = allocated(&records).unwrap_err();
        assert_eq!(
            err,
            IpamError::ConflictingPodIps {
                pod: "web".into(),
                ips: vec![ip("10.244.3.2"), ip("10.244.3.9")],
            }
        );
        assert!(err.to_string().contains("web"), "{err}");
    }

    #[test]
    fn allocated_rejects_one_ip_claimed_by_two_pods() {
        let records = vec![
            record("web.main", "web", Some("10.244.3.2"), true),
            record("db.main", "db", Some("10.244.3.2"), false),
        ];
        let err = allocated(&records).unwrap_err();
        assert_eq!(
            err,
            IpamError::DuplicateIp {
                ip: ip("10.244.3.2"),
                pods: vec!["db".into(), "web".into()],
            }
        );
    }

    /// Allocate, release (record removed), reallocate: the lowest free
    /// address is reused, and network/gateway/broadcast never issue.
    #[test]
    fn allocate_release_reallocate_reuses_lowest_free() {
        let none = BTreeMap::new();
        let mut held = BTreeMap::new();
        for (pod, want) in [
            ("a", "10.244.3.2"),
            ("b", "10.244.3.3"),
            ("c", "10.244.3.4"),
        ] {
            let got = lowest_free(slice(), gateway(), &held, &none, pod).unwrap();
            assert_eq!(got, ip(want), "pod {pod}");
            held.insert(pod.to_string(), got);
        }
        // Release b: its address is the lowest free again.
        held.remove("b");
        assert_eq!(
            lowest_free(slice(), gateway(), &held, &none, "d").unwrap(),
            ip("10.244.3.3")
        );
        // Reservations count as held, exactly like records.
        let reserved = map(&[("d", "10.244.3.3")]);
        assert_eq!(
            lowest_free(slice(), gateway(), &held, &reserved, "e").unwrap(),
            ip("10.244.3.5")
        );
        // A gateway that is not .1 is still reserved, and .1 issues.
        assert_eq!(
            lowest_free(slice(), ip("10.244.3.254"), &none, &none, "a").unwrap(),
            ip("10.244.3.1")
        );
        let gw_held = map(&[("a", "10.244.3.1")]);
        assert_eq!(
            lowest_free(slice(), ip("10.244.3.254"), &gw_held, &none, "b").unwrap(),
            ip("10.244.3.2")
        );
    }

    #[test]
    fn retained_ip_is_returned_for_the_same_pod() {
        let none = BTreeMap::new();
        // From records: a restarting Pod keeps its address even though
        // lower addresses are free.
        let held = map(&[("web", "10.244.3.7")]);
        assert_eq!(
            lowest_free(slice(), gateway(), &held, &none, "web").unwrap(),
            ip("10.244.3.7")
        );
        // From an in-memory reservation (allocated, not yet started).
        assert_eq!(
            lowest_free(slice(), gateway(), &none, &held, "web").unwrap(),
            ip("10.244.3.7")
        );
        // Same address in both is the normal start-in-flight state.
        assert_eq!(
            lowest_free(slice(), gateway(), &held, &held, "web").unwrap(),
            ip("10.244.3.7")
        );
        // Differing addresses in records vs reservations conflict.
        let reserved = map(&[("web", "10.244.3.8")]);
        assert_eq!(
            lowest_free(slice(), gateway(), &held, &reserved, "web").unwrap_err(),
            IpamError::ConflictingPodIps {
                pod: "web".into(),
                ips: vec![ip("10.244.3.7"), ip("10.244.3.8")],
            }
        );
        // A retained address another Pod also holds is a duplicate.
        let other = map(&[("db", "10.244.3.7")]);
        assert_eq!(
            lowest_free(slice(), gateway(), &held, &other, "web").unwrap_err(),
            IpamError::DuplicateIp {
                ip: ip("10.244.3.7"),
                pods: vec!["db".into(), "web".into()],
            }
        );
        // Retained network/gateway/broadcast addresses are corruption,
        // never handed back.
        for bad in ["10.244.3.0", "10.244.3.1", "10.244.3.255"] {
            let held = map(&[("web", bad)]);
            assert_eq!(
                lowest_free(slice(), gateway(), &held, &none, "web").unwrap_err(),
                IpamError::IpOutsideSlice {
                    pod: "web".into(),
                    ip: ip(bad),
                    slice: slice(),
                },
                "{bad}"
            );
        }
    }

    /// Restart with a live record: the recorded IP is not reissued to
    /// another Pod, and the Pod itself retains it.
    #[test]
    fn restart_with_live_record_does_not_reissue() {
        let records = vec![record("web.main", "web", Some("10.244.3.2"), true)];
        let held = allocated(&records).unwrap();
        let none = BTreeMap::new();
        assert_eq!(
            lowest_free(slice(), gateway(), &held, &none, "db").unwrap(),
            ip("10.244.3.3")
        );
        assert_eq!(
            lowest_free(slice(), gateway(), &held, &none, "web").unwrap(),
            ip("10.244.3.2")
        );
    }

    /// A dead Pod's record retains its IP until the record is removed;
    /// only then is the address reclaimed.
    #[test]
    fn dead_record_retains_ip_until_removed_then_reclaimed() {
        let records = vec![record("web.main", "web", Some("10.244.3.2"), false)];
        let held = allocated(&records).unwrap();
        let none = BTreeMap::new();
        assert_eq!(
            lowest_free(slice(), gateway(), &held, &none, "db").unwrap(),
            ip("10.244.3.3"),
            "exited-but-retained record must keep its IP"
        );
        // Record removed (container stopped): the IP is lowest again.
        let held = allocated(&[]).unwrap();
        assert_eq!(
            lowest_free(slice(), gateway(), &held, &none, "db").unwrap(),
            ip("10.244.3.2")
        );
    }

    #[test]
    fn exhaustion_on_a_slash30_names_the_slice() {
        // /30: .0 network, .1 gateway, .2 the only Pod address, .3
        // broadcast.
        let tiny: Ipv4Net = "10.244.3.0/30".parse().unwrap();
        let none = BTreeMap::new();
        assert_eq!(
            lowest_free(tiny, gateway(), &none, &none, "a").unwrap(),
            ip("10.244.3.2")
        );
        let held = map(&[("a", "10.244.3.2")]);
        let err = lowest_free(tiny, gateway(), &held, &none, "b").unwrap_err();
        assert_eq!(err, IpamError::Exhausted { slice: tiny });
        assert!(err.to_string().contains("10.244.3.0/30"), "{err}");
        assert!(err.to_string().contains("exhausted"), "{err}");
        // The holder itself still retains .2 on the full slice.
        assert_eq!(
            lowest_free(tiny, gateway(), &held, &none, "a").unwrap(),
            ip("10.244.3.2")
        );
        // A /31 has no usable address at all.
        let p2p: Ipv4Net = "10.244.3.0/31".parse().unwrap();
        assert_eq!(
            lowest_free(p2p, gateway(), &none, &none, "a").unwrap_err(),
            IpamError::Exhausted { slice: p2p }
        );
    }

    #[test]
    fn held_ip_outside_the_slice_fails_visibly() {
        let none = BTreeMap::new();
        // The slice changed under an existing record.
        let held = map(&[("web", "10.244.9.2")]);
        let err = lowest_free(slice(), gateway(), &held, &none, "db").unwrap_err();
        assert_eq!(
            err,
            IpamError::IpOutsideSlice {
                pod: "web".into(),
                ip: ip("10.244.9.2"),
                slice: slice(),
            }
        );
        assert!(err.to_string().contains("web"), "{err}");
        assert!(err.to_string().contains("10.244.3.0/24"), "{err}");
        // Reservations are validated the same way, and a retained
        // out-of-slice address is not handed back either.
        assert!(matches!(
            lowest_free(slice(), gateway(), &none, &held, "db"),
            Err(IpamError::IpOutsideSlice { .. })
        ));
        assert!(matches!(
            lowest_free(slice(), gateway(), &held, &none, "web"),
            Err(IpamError::IpOutsideSlice { .. })
        ));
    }

    #[test]
    fn duplicate_ip_across_records_and_reservations_fails() {
        let held = map(&[("web", "10.244.3.2")]);
        let reserved = map(&[("db", "10.244.3.2")]);
        assert_eq!(
            lowest_free(slice(), gateway(), &held, &reserved, "cache").unwrap_err(),
            IpamError::DuplicateIp {
                ip: ip("10.244.3.2"),
                pods: vec!["db".into(), "web".into()],
            }
        );
    }

    #[test]
    fn corrupt_record_error_names_the_id_and_the_fix() {
        let err = IpamError::CorruptRecord {
            id: "web.main".into(),
            reason: "corrupt container record: pod_ip".into(),
        };
        let msg = err.to_string();
        assert!(msg.contains("web.main"), "{msg}");
        assert!(msg.contains("remove the record directory"), "{msg}");
        // Usable as a std error.
        let _: &dyn std::error::Error = &err;
    }
}
