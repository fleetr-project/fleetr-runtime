//! PoC for fleetr-runtime#1: probe which isolation primitives work here.
//!
//! Every probe runs in a forked child so that namespace and mount changes
//! never leak into this process or the host. Only raw syscalls and netlink
//! are used; no external commands. Run as root: `cargo run --release`.

use std::ffi::CString;
use std::io::Error;

type Probe = fn() -> Result<String, String>;

fn main() {
    let probes: &[(&str, Probe)] = &[
        ("unshare CLONE_NEWPID", || unshare(libc::CLONE_NEWPID)),
        ("unshare CLONE_NEWNS", || unshare(libc::CLONE_NEWNS)),
        ("unshare CLONE_NEWUTS", unshare_uts),
        ("unshare CLONE_NEWIPC", || unshare(libc::CLONE_NEWIPC)),
        ("unshare CLONE_NEWNET", || unshare(libc::CLONE_NEWNET)),
        ("unshare CLONE_NEWUSER", || unshare(libc::CLONE_NEWUSER)),
        ("unshare CLONE_NEWCGROUP", || unshare(libc::CLONE_NEWCGROUP)),
        ("pid namespace: child is pid 1", pid1),
        ("pivot_root into tmpfs rootfs", pivot_root),
        ("overlayfs mount (upper on tmpfs)", overlay),
        ("cgroup v1 memory+pids limit", cgroup_v1),
        ("cgroup v2 pids limit", || cgroup_v2(&[("pids.max", "32")])),
        ("cgroup v2 create+join, no limit", || cgroup_v2(&[])),
        ("netlink veth pair (in new netns)", || netlink_link("veth")),
        ("netlink bridge (in new netns)", || netlink_link("bridge")),
    ];
    for (name, probe) in probes {
        let res = in_child(*probe);
        let (tag, msg) = match res {
            Ok(m) => ("WORKS", m),
            Err(m) => ("FAILS", m),
        };
        println!("{tag:5} | {name} | {msg}");
    }
}

/// Fork, run `f` in the child, and pass the result back through a pipe.
fn in_child(f: Probe) -> Result<String, String> {
    let mut fds = [0; 2];
    // SAFETY: syscall boundary; fds is a valid 2-element array.
    check(unsafe { libc::pipe(fds.as_mut_ptr()) })?;
    // SAFETY: syscall boundary; the child only runs the probe and _exits.
    let pid = check(unsafe { libc::fork() })?;
    if pid == 0 {
        let out = match f() {
            Ok(m) => format!("O{m}"),
            Err(m) => format!("E{m}"),
        };
        // SAFETY: syscall boundary; writing a valid buffer then exiting without unwinding.
        unsafe {
            libc::write(fds[1], out.as_ptr().cast(), out.len());
            libc::_exit(0);
        }
    }
    // SAFETY: syscall boundary; closing our copy of the write end, then reading into a valid buffer.
    unsafe { libc::close(fds[1]) };
    let mut buf = vec![0u8; 4096];
    // SAFETY: syscall boundary; buf is valid for buf.len() bytes.
    let n = unsafe { libc::read(fds[0], buf.as_mut_ptr().cast(), buf.len()) };
    let mut status = 0;
    // SAFETY: syscall boundary; reaping our own child.
    unsafe {
        libc::close(fds[0]);
        libc::waitpid(pid, &mut status, 0);
    }
    let s = String::from_utf8_lossy(&buf[..n.max(0) as usize]).to_string();
    match s.split_at(s.len().min(1)) {
        ("O", m) => Ok(m.to_string()),
        ("E", m) => Err(m.to_string()),
        _ => Err(format!("child died, wait status {status}")),
    }
}

fn check(rc: libc::c_int) -> Result<libc::c_int, String> {
    if rc < 0 {
        Err(errno())
    } else {
        Ok(rc)
    }
}

fn errno() -> String {
    let e = Error::last_os_error();
    format!("errno {} ({e})", e.raw_os_error().unwrap_or(0))
}

fn cstr(s: &str) -> CString {
    CString::new(s).expect("no interior NUL")
}

fn unshare(flags: libc::c_int) -> Result<String, String> {
    // SAFETY: syscall boundary; unshare only affects this forked child.
    check(unsafe { libc::unshare(flags) }).map(|_| "ok".into())
}

fn unshare_uts() -> Result<String, String> {
    unshare(libc::CLONE_NEWUTS)?;
    let name = b"fleetr-poc";
    // SAFETY: syscall boundary; name is a valid buffer of the given length.
    check(unsafe { libc::sethostname(name.as_ptr().cast(), name.len()) })?;
    Ok("ok, sethostname in new UTS ns".into())
}

fn pid1() -> Result<String, String> {
    unshare(libc::CLONE_NEWPID)?;
    // The first fork after unshare(NEWPID) becomes pid 1 of the new namespace.
    let inner: Probe = || {
        // SAFETY: syscall boundary; getpid has no preconditions.
        let p = unsafe { libc::getpid() };
        if p == 1 {
            Ok("getpid() == 1".into())
        } else {
            Err(format!("getpid() == {p}"))
        }
    };
    in_child(inner)
}

fn mount(
    src: &str,
    target: &str,
    fstype: &str,
    flags: libc::c_ulong,
    data: &str,
) -> Result<(), String> {
    let (s, t, f, d) = (cstr(src), cstr(target), cstr(fstype), cstr(data));
    // SAFETY: syscall boundary; all pointers are valid NUL-terminated strings.
    check(unsafe { libc::mount(s.as_ptr(), t.as_ptr(), f.as_ptr(), flags, d.as_ptr().cast()) })
        .map(|_| ())
        .map_err(|e| format!("mount {fstype} on {target}: {e}"))
}

/// New mount ns with private propagation and a fresh tmpfs at `dir`.
fn private_tmpfs(dir: &str) -> Result<(), String> {
    unshare(libc::CLONE_NEWNS)?;
    let root = cstr("/");
    // SAFETY: syscall boundary; make every mount private so nothing propagates to the host.
    check(unsafe {
        libc::mount(
            std::ptr::null(),
            root.as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    })
    .map_err(|e| format!("make / private: {e}"))?;
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    mount("tmpfs", dir, "tmpfs", 0, "size=16m")
}

fn pivot_root() -> Result<String, String> {
    let new = format!("/tmp/fleetr-poc-root-{}", std::process::id());
    private_tmpfs(&new)?;
    std::fs::create_dir(format!("{new}/old")).map_err(|e| e.to_string())?;
    std::fs::write(format!("{new}/marker"), b"x").map_err(|e| e.to_string())?;
    let (n, o) = (cstr(&new), cstr(&format!("{new}/old")));
    // SAFETY: syscall boundary; pivot_root has no libc wrapper, both paths are valid.
    check(unsafe { libc::syscall(libc::SYS_pivot_root, n.as_ptr(), o.as_ptr()) as libc::c_int })
        .map_err(|e| format!("pivot_root: {e}"))?;
    std::env::set_current_dir("/").map_err(|e| e.to_string())?;
    let old = cstr("/old");
    // SAFETY: syscall boundary; detaching the old root inside our private mount ns.
    check(unsafe { libc::umount2(old.as_ptr(), libc::MNT_DETACH) })
        .map_err(|e| format!("umount old root: {e}"))?;
    if std::path::Path::new("/marker").exists() {
        Ok("ok, /marker visible and old root detached".into())
    } else {
        Err("pivot_root returned ok but /marker is missing".into())
    }
}

fn overlay() -> Result<String, String> {
    let base = format!("/tmp/fleetr-poc-ovl-{}", std::process::id());
    private_tmpfs(&base)?;
    for d in ["lower", "upper", "work", "merged"] {
        std::fs::create_dir(format!("{base}/{d}")).map_err(|e| e.to_string())?;
    }
    std::fs::write(format!("{base}/lower/a"), b"lower").map_err(|e| e.to_string())?;
    let opts = format!("lowerdir={base}/lower,upperdir={base}/upper,workdir={base}/work");
    mount("overlay", &format!("{base}/merged"), "overlay", 0, &opts)?;
    let seen = std::fs::read_to_string(format!("{base}/merged/a")).map_err(|e| e.to_string())?;
    std::fs::write(format!("{base}/merged/b"), b"upper").map_err(|e| e.to_string())?;
    let copied = std::path::Path::new(&format!("{base}/upper/b")).exists();
    if seen == "lower" && copied {
        Ok("ok, lower file readable, write lands in upper".into())
    } else {
        Err(format!("unexpected: seen={seen:?} upper_has_b={copied}"))
    }
}

/// Create a cgroup dir, write `limits`, move ourselves in, read back, then clean up.
fn cgroup_try(dir: &str, limits: &[(&str, &str)]) -> Result<String, String> {
    std::fs::create_dir(dir).map_err(|e| format!("mkdir {dir}: {e}"))?;
    let res = (|| {
        for (file, val) in limits {
            std::fs::write(format!("{dir}/{file}"), val)
                .map_err(|e| format!("write {file}: {e}"))?;
            let back =
                std::fs::read_to_string(format!("{dir}/{file}")).map_err(|e| e.to_string())?;
            if back.trim() != *val {
                return Err(format!("{file} reads back {:?}", back.trim()));
            }
        }
        std::fs::write(
            format!("{dir}/cgroup.procs"),
            std::process::id().to_string(),
        )
        .map_err(|e| format!("join cgroup.procs: {e}"))
    })();
    // Leave the cgroup again so it can be removed.
    let parent = std::path::Path::new(dir).parent().unwrap();
    let _ = std::fs::write(parent.join("cgroup.procs"), std::process::id().to_string());
    let _ = std::fs::remove_dir(dir);
    res.map(|_| format!("ok, {dir}"))
}

fn cgroup_v1() -> Result<String, String> {
    let id = std::process::id();
    let a = cgroup_try(
        &format!("/sys/fs/cgroup/memory/fleetr-poc-{id}"),
        &[("memory.limit_in_bytes", "67108864")],
    )?;
    let b = cgroup_try(
        &format!("/sys/fs/cgroup/pids/fleetr-poc-{id}"),
        &[("pids.max", "32")],
    )?;
    Ok(format!("{a}; {b}"))
}

fn cgroup_v2(limits: &[(&str, &str)]) -> Result<String, String> {
    let root = ["/sys/fs/cgroup/unified", "/sys/fs/cgroup"]
        .into_iter()
        .find(|r| std::path::Path::new(&format!("{r}/cgroup.controllers")).exists())
        .ok_or("no cgroup2 mount found")?;
    let ctrls = std::fs::read_to_string(format!("{root}/cgroup.controllers")).unwrap_or_default();
    let dir = format!("{root}/fleetr-poc-{}", std::process::id());
    cgroup_try(&dir, limits)
        .map_err(|e| format!("{e}; {root}/cgroup.controllers = {:?}", ctrls.trim()))
}

// --- netlink (rtnetlink) ---------------------------------------------------

const IFLA_IFNAME: u16 = 3;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;
const VETH_INFO_PEER: u16 = 1;
const NLA_F_NESTED: u16 = 1 << 15;

fn nla(ty: u16, payload: &[u8]) -> Vec<u8> {
    let len = 4 + payload.len();
    let mut v = Vec::with_capacity((len + 3) & !3);
    v.extend_from_slice(&(len as u16).to_ne_bytes());
    v.extend_from_slice(&ty.to_ne_bytes());
    v.extend_from_slice(payload);
    v.resize((len + 3) & !3, 0);
    v
}

fn ifname(name: &str) -> Vec<u8> {
    let mut s = name.as_bytes().to_vec();
    s.push(0);
    nla(IFLA_IFNAME, &s)
}

/// 16-byte struct ifinfomsg, all zero (family AF_UNSPEC).
fn ifinfomsg() -> Vec<u8> {
    vec![0u8; 16]
}

fn netlink_link(kind: &str) -> Result<String, String> {
    // Work in a fresh netns so the host network is never touched.
    unshare(libc::CLONE_NEWNET)?;
    let mut info = nla(IFLA_INFO_KIND, kind.as_bytes());
    if kind == "veth" {
        let mut peer = ifinfomsg();
        peer.extend(ifname("fpoc1"));
        info.extend(nla(
            IFLA_INFO_DATA | NLA_F_NESTED,
            &nla(VETH_INFO_PEER | NLA_F_NESTED, &peer),
        ));
    }
    let mut body = ifinfomsg();
    body.extend(ifname("fpoc0"));
    body.extend(nla(IFLA_LINKINFO | NLA_F_NESTED, &info));

    let flags =
        (libc::NLM_F_REQUEST | libc::NLM_F_ACK | libc::NLM_F_CREATE | libc::NLM_F_EXCL) as u16;
    let mut msg = Vec::new();
    msg.extend_from_slice(&((16 + body.len()) as u32).to_ne_bytes());
    msg.extend_from_slice(&libc::RTM_NEWLINK.to_ne_bytes());
    msg.extend_from_slice(&flags.to_ne_bytes());
    msg.extend_from_slice(&1u32.to_ne_bytes()); // seq
    msg.extend_from_slice(&0u32.to_ne_bytes()); // pid
    msg.extend(body);

    // SAFETY: syscall boundary; opening a netlink socket in our private netns.
    let fd = check(unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    })
    .map_err(|e| format!("socket(AF_NETLINK): {e}"))?;
    // SAFETY: syscall boundary; msg is valid for its length. Kernel is the default destination.
    let sent = unsafe { libc::send(fd, msg.as_ptr().cast(), msg.len(), 0) };
    if sent < 0 {
        return Err(format!("send: {}", errno()));
    }
    let mut buf = [0u8; 1024];
    // SAFETY: syscall boundary; buf is valid for its length.
    let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
    // SAFETY: syscall boundary; closing our own fd.
    unsafe { libc::close(fd) };
    if n < 20 {
        return Err(format!("short netlink reply ({n} bytes): {}", errno()));
    }
    let ty = u16::from_ne_bytes([buf[4], buf[5]]);
    let err = i32::from_ne_bytes([buf[16], buf[17], buf[18], buf[19]]);
    if ty != libc::NLMSG_ERROR as u16 {
        return Err(format!("unexpected reply type {ty}"));
    }
    if err != 0 {
        return Err(format!(
            "RTM_NEWLINK {kind}: errno {} ({})",
            -err,
            Error::from_raw_os_error(-err)
        ));
    }
    let peer_ok = kind != "veth" || if_exists("fpoc1");
    Ok(format!(
        "ok, RTM_NEWLINK acked{}",
        if peer_ok { "" } else { " (peer not found)" }
    ))
}

fn if_exists(name: &str) -> bool {
    let c = cstr(name);
    // SAFETY: syscall boundary; c is a valid NUL-terminated string.
    unsafe { libc::if_nametoindex(c.as_ptr()) != 0 }
}
