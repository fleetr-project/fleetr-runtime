//! CRIU checkpoint/restore of a running process tree (fleetr-runtime#40,
//! design in fleetr `docs/live-migration.md`, decided by fleetr#148).
//!
//! The mechanism is CRIU through its library interface (`libcriu`),
//! loaded dynamically at runtime: there is no link-time dependency, so
//! this crate builds and `scripts/check.sh` passes on machines without
//! CRIU, and no `criu` CLI is shelled out to (RULES.md #1; the design
//! doc requires a human-approved exception before any CLI fallback
//! could ship, and this module does not implement one).
//!
//! Absence of CRIU is a detected capability, never a surprise
//! mid-cutover: [`capability`] probes the library, the kernel
//! (`criu_check`), and privilege (`CAP_SYS_ADMIN` effective, which
//! checkpoint/restore needs over the target's namespaces plus ptrace
//! access to its processes) and names every reason it is unavailable.
//! The pure assessment ([`assess`]) is unit-tested with fakes; the real
//! dump/restore is exercised by the gated test in
//! `tests/checkpoint.rs` (`FLEETR_REQUIRE_CRIU=1`, run as root by
//! `.github/workflows/criu-e2e.yml` on `ubuntu-latest`, and by
//! `scripts/criu-poc.sh` on a real host).
//!
//! A checkpoint image is process memory in cleartext (secrets, keys,
//! user data). [`ImageDir`] therefore creates the image directory
//! `0700`, marks it as ours, and [`ImageDir::cleanup`] refuses to
//! delete a directory without that mark. Encryption at rest and
//! transfer are the migration orchestration's job
//! (fleetr-project/fleetr-migrate#3), not this module's.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Why checkpoint/restore is unavailable on this host. Every applicable
/// reason is reported, not just the first, so an operator fixing one
/// problem is not surprised by the next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unavailable {
    /// Checkpoint/restore is Linux-only (CRIU, namespaces, ptrace).
    NotLinux { os: String },
    /// `libcriu` could not be loaded from any searched name/path.
    /// `FLEETR_LIBCRIU_PATH` overrides the search when set.
    LibraryMissing { searched: Vec<String> },
    /// The library loaded but `criu_check` failed: the kernel lacks
    /// checkpoint/restore support CRIU needs, or the check itself was
    /// denied. `code` is the raw `criu_check` return value.
    KernelCheckFailed { code: i32 },
    /// The effective capability set has no `CAP_SYS_ADMIN` (and euid is
    /// not 0). Dump/restore would fail on ptrace/namespace access.
    InsufficientPrivilege,
}

impl fmt::Display for Unavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Unavailable::NotLinux { os } => {
                write!(f, "checkpoint/restore is only supported on Linux, not on {os}")
            }
            Unavailable::LibraryMissing { searched } => write!(
                f,
                "libcriu not found (searched: {}); install CRIU or set FLEETR_LIBCRIU_PATH",
                searched.join(", ")
            ),
            Unavailable::KernelCheckFailed { code } => write!(
                f,
                "criu_check failed (returned {code}): kernel checkpoint/restore support missing or denied"
            ),
            Unavailable::InsufficientPrivilege => write!(
                f,
                "CAP_SYS_ADMIN is not effective (and euid is not 0): checkpoint/restore needs it over the target namespaces"
            ),
        }
    }
}

/// The host's checkpoint/restore capability, as probed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capability {
    /// Raw version integer reported by `criu_get_criu_version`, when
    /// the loaded library exports it. Kept raw: the encoding is
    /// libcriu's, and compatibility decisions belong to the migration
    /// precheck, which compares source and target values.
    pub version: Option<u32>,
    /// Empty iff checkpoint/restore is available.
    pub unavailable: Vec<Unavailable>,
}

impl Capability {
    pub fn available(&self) -> bool {
        self.unavailable.is_empty()
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.available() {
            match self.version {
                Some(v) => write!(f, "CRIU available (libcriu version value {v})"),
                None => write!(f, "CRIU available (libcriu version not reported)"),
            }
        } else {
            let reasons: Vec<String> = self.unavailable.iter().map(|u| u.to_string()).collect();
            write!(f, "CRIU unavailable: {}", reasons.join("; "))
        }
    }
}

/// Probe inputs for [`assess`], separated from the probing itself so
/// the decision logic is testable with fakes on any machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeInputs {
    pub linux: bool,
    pub os: String,
    pub library_found: bool,
    pub searched: Vec<String>,
    /// `None` when the check was not run (no library / not Linux).
    pub kernel_check: Option<Result<(), i32>>,
    pub privileged: bool,
    pub version: Option<u32>,
}

/// Decide availability from probe inputs. Pure: no I/O.
pub fn assess(inputs: ProbeInputs) -> Capability {
    let mut unavailable = Vec::new();
    if !inputs.linux {
        unavailable.push(Unavailable::NotLinux { os: inputs.os });
        return Capability {
            version: None,
            unavailable,
        };
    }
    if !inputs.library_found {
        unavailable.push(Unavailable::LibraryMissing {
            searched: inputs.searched,
        });
    }
    if let Some(Err(code)) = inputs.kernel_check {
        unavailable.push(Unavailable::KernelCheckFailed { code });
    }
    if !inputs.privileged {
        unavailable.push(Unavailable::InsufficientPrivilege);
    }
    Capability {
        version: inputs.version,
        unavailable,
    }
}

/// `CAP_SYS_ADMIN` in the kernel capability numbering.
const CAP_SYS_ADMIN: u64 = 21;

/// Parse the `CapEff:` mask out of `/proc/self/status` text.
pub fn parse_cap_eff(status: &str) -> Option<u64> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("CapEff:") {
            return u64::from_str_radix(rest.trim(), 16).ok();
        }
    }
    None
}

/// Whether a `CapEff` mask carries `CAP_SYS_ADMIN`.
pub fn cap_eff_has_sys_admin(cap_eff: u64) -> bool {
    cap_eff & (1u64 << CAP_SYS_ADMIN) != 0
}

/// Names/paths searched for `libcriu`, in order. An explicit
/// `FLEETR_LIBCRIU_PATH` is searched first and exclusively: an operator
/// who pinned a library must not silently get a different one.
pub fn library_search_paths(env_override: Option<&str>) -> Vec<String> {
    if let Some(path) = env_override {
        if !path.is_empty() {
            return vec![path.to_string()];
        }
    }
    [
        "libcriu.so.2",
        "libcriu.so",
        "/usr/lib/x86_64-linux-gnu/libcriu.so.2",
        "/usr/lib/aarch64-linux-gnu/libcriu.so.2",
        "/usr/lib/riscv64-linux-gnu/libcriu.so.2",
        "/usr/lib/arm-linux-gnueabihf/libcriu.so.2",
        "/usr/lib64/libcriu.so.2",
        "/usr/lib/libcriu.so.2",
        "/usr/local/lib/libcriu.so.2",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// Marker file proving an [`ImageDir`] is ours to delete.
const IMAGE_MARKER: &str = ".fleetr-checkpoint-image";

/// A checkpoint image directory: created `0700` (it will hold process
/// memory), marked, inventoried, and cleaned up only when marked.
#[derive(Debug)]
pub struct ImageDir {
    path: PathBuf,
}

impl ImageDir {
    /// Create (or adopt an empty) image directory at `path`, mode
    /// `0700` on Unix. Refuses a non-empty directory: dumping into a
    /// directory with stale images would mix two checkpoints.
    pub fn create(path: impl Into<PathBuf>) -> io::Result<ImageDir> {
        let path = path.into();
        fs::create_dir_all(&path)?;
        let mut entries = fs::read_dir(&path)?;
        if entries.next().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("checkpoint image dir {} is not empty", path.display()),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        }
        fs::write(path.join(IMAGE_MARKER), b"fleetr checkpoint image\n")?;
        Ok(ImageDir { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Sorted `(file name, bytes)` for every file in the image,
    /// excluding the marker. The transfer layer uses this to know what
    /// to move and to verify the copy.
    pub fn inventory(&self) -> io::Result<Vec<(String, u64)>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.path)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == IMAGE_MARKER {
                continue;
            }
            let meta = entry.metadata()?;
            if meta.is_file() {
                out.push((name, meta.len()));
            }
        }
        out.sort();
        Ok(out)
    }

    pub fn total_bytes(&self) -> io::Result<u64> {
        Ok(self.inventory()?.iter().map(|(_, n)| n).sum())
    }

    /// Delete the image. Refuses when the marker is missing, so a
    /// wrong path can never turn cleanup into deleting someone else's
    /// directory. (Secure overwrite is the caller's policy decision;
    /// the design doc requires deletion at teardown/abort, and this is
    /// that deletion.)
    pub fn cleanup(self) -> io::Result<()> {
        if !self.path.join(IMAGE_MARKER).is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refusing to delete {}: no fleetr checkpoint marker",
                    self.path.display()
                ),
            ));
        }
        fs::remove_dir_all(&self.path)
    }
}

/// Options for [`dump`]. Defaults are the Pod case: the source is
/// stopped by the dump (it stays frozen-but-resumable only via the
/// image, per the design's failure semantics), no established TCP, no
/// external Unix sockets (both rejected by precheck in v1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DumpOptions {
    /// Keep the source running after the dump (pre-dump rounds).
    pub leave_running: bool,
    /// The process tree is a shell job (has a controlling terminal /
    /// is a session leader outside its own namespaces). The PoC test
    /// sets this; a Pod's pid 1 does not need it.
    pub shell_job: bool,
    pub tcp_established: bool,
    pub ext_unix_sk: bool,
}

/// Options for [`restore`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RestoreOptions {
    pub shell_job: bool,
}

#[derive(Debug)]
pub enum CheckpointError {
    /// Detected up front by [`capability`]; nothing was touched.
    Unavailable(Vec<Unavailable>),
    InvalidPid(i32),
    Image(io::Error),
    /// `criu_dump` returned this raw (negative) code. The dump log in
    /// the image dir (`dump.log`) carries CRIU's own diagnosis.
    DumpFailed {
        code: i32,
    },
    /// `criu_restore_child` returned this raw (negative) code; see
    /// `restore.log` in the image dir.
    RestoreFailed {
        code: i32,
    },
    /// The loaded library lacks a symbol this module requires (a
    /// libcriu too old to drive).
    SymbolMissing(&'static str),
}

impl fmt::Display for CheckpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CheckpointError::Unavailable(reasons) => {
                let reasons: Vec<String> = reasons.iter().map(|u| u.to_string()).collect();
                write!(f, "checkpoint/restore unavailable: {}", reasons.join("; "))
            }
            CheckpointError::InvalidPid(pid) => write!(f, "invalid pid {pid}"),
            CheckpointError::Image(e) => write!(f, "checkpoint image dir: {e}"),
            CheckpointError::DumpFailed { code } => {
                write!(
                    f,
                    "criu_dump failed (returned {code}); see dump.log in the image dir"
                )
            }
            CheckpointError::RestoreFailed { code } => write!(
                f,
                "criu_restore_child failed (returned {code}); see restore.log in the image dir"
            ),
            CheckpointError::SymbolMissing(name) => {
                write!(f, "libcriu does not export {name}; library too old")
            }
        }
    }
}

impl std::error::Error for CheckpointError {}

/// Probe this host. Cheap enough for agent startup / Node capability
/// reporting; it does not dump or restore anything.
pub fn capability() -> Capability {
    #[cfg(target_os = "linux")]
    {
        linux::capability()
    }
    #[cfg(not(target_os = "linux"))]
    {
        assess(ProbeInputs {
            linux: false,
            os: std::env::consts::OS.to_string(),
            library_found: false,
            searched: Vec::new(),
            kernel_check: None,
            privileged: false,
            version: None,
        })
    }
}

/// Checkpoint the process tree rooted at `pid` into `image`. Unless
/// `leave_running` is set, the source processes are killed by the dump
/// (that is CRIU's semantics and the migration commit model: at most
/// one copy ever executes).
pub fn dump(pid: i32, image: &ImageDir, opts: DumpOptions) -> Result<(), CheckpointError> {
    if pid <= 1 {
        return Err(CheckpointError::InvalidPid(pid));
    }
    #[cfg(target_os = "linux")]
    {
        linux::dump(pid, image, opts)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (image, opts);
        Err(CheckpointError::Unavailable(capability().unavailable))
    }
}

/// Restore the checkpoint in `image` as a child of this process;
/// returns the restored root pid. The caller owns that pid's lifecycle
/// from here (it is not registered as a container by this call;
/// re-adoption into the runtime record is orchestration work).
pub fn restore(image: &ImageDir, opts: RestoreOptions) -> Result<i32, CheckpointError> {
    #[cfg(target_os = "linux")]
    {
        linux::restore(image, opts)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (image, opts);
        Err(CheckpointError::Unavailable(capability().unavailable))
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::ffi::CString;
    use std::os::unix::io::AsRawFd;
    use std::sync::Mutex;

    /// libcriu keeps its options in process-global state, so every
    /// init/set/call sequence is serialized.
    static LIBCRIU_LOCK: Mutex<()> = Mutex::new(());

    type InitOpts = unsafe extern "C" fn() -> i32;
    type SetPid = unsafe extern "C" fn(i32);
    type SetImagesDirFd = unsafe extern "C" fn(i32);
    type SetBool = unsafe extern "C" fn(bool);
    type SetLogLevel = unsafe extern "C" fn(i32);
    type SetLogFile = unsafe extern "C" fn(*const std::ffi::c_char);
    type Dump = unsafe extern "C" fn() -> i32;
    type RestoreChild = unsafe extern "C" fn() -> i32;
    type Check = unsafe extern "C" fn() -> i32;
    type GetVersion = unsafe extern "C" fn() -> i32;

    struct Library {
        handle: *mut std::ffi::c_void,
    }

    impl Drop for Library {
        fn drop(&mut self) {
            // SAFETY: handle came from dlopen and is closed once, here.
            unsafe { libc::dlclose(self.handle) };
        }
    }

    impl Library {
        fn open(searched: &[String]) -> Option<Library> {
            for name in searched {
                let Ok(cname) = CString::new(name.as_str()) else {
                    continue;
                };
                // SAFETY: cname is a valid NUL-terminated string for
                // the call; RTLD_NOW resolves symbols up front so a
                // broken library fails here, not mid-dump.
                let handle = unsafe { libc::dlopen(cname.as_ptr(), libc::RTLD_NOW) };
                if !handle.is_null() {
                    return Some(Library { handle });
                }
            }
            None
        }

        fn symbol<T>(&self, name: &'static str) -> Result<T, CheckpointError> {
            let cname = CString::new(name).expect("symbol names have no NUL");
            // SAFETY: handle is a live dlopen handle; the caller
            // transmutes to the exact libcriu signature for `name`
            // (see the type aliases above, from criu/criu.h).
            let ptr = unsafe { libc::dlsym(self.handle, cname.as_ptr()) };
            if ptr.is_null() {
                return Err(CheckpointError::SymbolMissing(name));
            }
            // SAFETY: ptr is non-null and, for the names used here,
            // points at a function of type T per criu/criu.h.
            Ok(unsafe { std::mem::transmute_copy(&ptr) })
        }

        fn optional_symbol<T>(&self, name: &'static str) -> Option<T> {
            self.symbol(name).ok()
        }
    }

    fn searched() -> Vec<String> {
        library_search_paths(std::env::var("FLEETR_LIBCRIU_PATH").ok().as_deref())
    }

    fn privileged() -> bool {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            return true;
        }
        fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| parse_cap_eff(&s))
            .map(cap_eff_has_sys_admin)
            .unwrap_or(false)
    }

    pub fn capability() -> Capability {
        let _guard = LIBCRIU_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        capability_locked()
    }

    /// [`capability`] with LIBCRIU_LOCK already held (dump/restore
    /// hold it across the whole init/set/call sequence; the mutex is
    /// not reentrant).
    fn capability_locked() -> Capability {
        let searched = searched();
        let (library_found, kernel_check, version) = match Library::open(&searched) {
            None => (false, None, None),
            Some(lib) => {
                let version = lib
                    .optional_symbol::<GetVersion>("criu_get_criu_version")
                    .map(|get| {
                        // SAFETY: signature per criu/criu.h; no args,
                        // returns the version value.
                        let v = unsafe { get() };
                        v.max(0) as u32
                    });
                let kernel_check = match lib.symbol::<Check>("criu_check") {
                    Ok(check) => {
                        // criu_check needs initialized options in some
                        // libcriu versions; init is harmless in others.
                        if let Ok(init) = lib.symbol::<InitOpts>("criu_init_opts") {
                            // SAFETY: signature per criu/criu.h.
                            unsafe { init() };
                        }
                        // SAFETY: signature per criu/criu.h; probes
                        // kernel support, dumps nothing.
                        let code = unsafe { check() };
                        Some(if code == 0 { Ok(()) } else { Err(code) })
                    }
                    Err(_) => Some(Err(-1)),
                };
                (true, kernel_check, version)
            }
        };
        assess(ProbeInputs {
            linux: true,
            os: std::env::consts::OS.to_string(),
            library_found,
            searched,
            kernel_check,
            privileged: privileged(),
            version,
        })
    }

    fn open_library() -> Result<Library, CheckpointError> {
        let cap = capability_locked();
        if !cap.available() {
            return Err(CheckpointError::Unavailable(cap.unavailable));
        }
        Library::open(&searched()).ok_or_else(|| {
            CheckpointError::Unavailable(vec![Unavailable::LibraryMissing {
                searched: searched(),
            }])
        })
    }

    fn images_dir_fd(image: &ImageDir) -> Result<fs::File, CheckpointError> {
        fs::File::open(image.path()).map_err(CheckpointError::Image)
    }

    pub fn dump(pid: i32, image: &ImageDir, opts: DumpOptions) -> Result<(), CheckpointError> {
        let _guard = LIBCRIU_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let lib = open_library()?;
        let dir = images_dir_fd(image)?;
        // SAFETY (all calls below): signatures are libcriu's
        // (criu/criu.h); options are set after criu_init_opts and
        // before criu_dump, under LIBCRIU_LOCK, with the images-dir
        // fd kept open in `dir` for the whole call.
        unsafe {
            let init: InitOpts = lib.symbol("criu_init_opts")?;
            init();
            let set_pid: SetPid = lib.symbol("criu_set_pid")?;
            set_pid(pid);
            let set_fd: SetImagesDirFd = lib.symbol("criu_set_images_dir_fd")?;
            set_fd(dir.as_raw_fd());
            let set_leave: SetBool = lib.symbol("criu_set_leave_running")?;
            set_leave(opts.leave_running);
            let set_shell: SetBool = lib.symbol("criu_set_shell_job")?;
            set_shell(opts.shell_job);
            let set_tcp: SetBool = lib.symbol("criu_set_tcp_established")?;
            set_tcp(opts.tcp_established);
            let set_ext: SetBool = lib.symbol("criu_set_ext_unix_sk")?;
            set_ext(opts.ext_unix_sk);
            if let Ok(set_level) = lib.symbol::<SetLogLevel>("criu_set_log_level") {
                set_level(4);
            }
            if let Ok(set_log) = lib.symbol::<SetLogFile>("criu_set_log_file") {
                let log = CString::new("dump.log").expect("no NUL");
                set_log(log.as_ptr());
            }
            let dump: Dump = lib.symbol("criu_dump")?;
            let code = dump();
            if code == 0 {
                Ok(())
            } else {
                Err(CheckpointError::DumpFailed { code })
            }
        }
    }

    pub fn restore(image: &ImageDir, opts: RestoreOptions) -> Result<i32, CheckpointError> {
        let _guard = LIBCRIU_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let lib = open_library()?;
        let dir = images_dir_fd(image)?;
        // SAFETY (all calls below): signatures are libcriu's
        // (criu/criu.h); options are set after criu_init_opts and
        // before criu_restore_child, under LIBCRIU_LOCK, with the
        // images-dir fd kept open in `dir` for the whole call.
        // criu_restore_child forks; the restored tree is our child.
        unsafe {
            let init: InitOpts = lib.symbol("criu_init_opts")?;
            init();
            let set_fd: SetImagesDirFd = lib.symbol("criu_set_images_dir_fd")?;
            set_fd(dir.as_raw_fd());
            let set_shell: SetBool = lib.symbol("criu_set_shell_job")?;
            set_shell(opts.shell_job);
            if let Ok(set_level) = lib.symbol::<SetLogLevel>("criu_set_log_level") {
                set_level(4);
            }
            if let Ok(set_log) = lib.symbol::<SetLogFile>("criu_set_log_file") {
                let log = CString::new("restore.log").expect("no NUL");
                set_log(log.as_ptr());
            }
            let restore_child: RestoreChild = lib.symbol("criu_restore_child")?;
            let pid = restore_child();
            if pid > 0 {
                Ok(pid)
            } else {
                Err(CheckpointError::RestoreFailed { code: pid })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_dir(tag: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "fleetr-runtime-checkpoint-{tag}-{}-{n}",
            std::process::id()
        ))
    }

    fn inputs() -> ProbeInputs {
        ProbeInputs {
            linux: true,
            os: "linux".into(),
            library_found: true,
            searched: vec!["libcriu.so.2".into()],
            kernel_check: Some(Ok(())),
            privileged: true,
            version: Some(31601),
        }
    }

    #[test]
    fn assess_available_only_when_every_probe_passes() {
        let cap = assess(inputs());
        assert!(cap.available(), "{cap}");
        assert_eq!(cap.version, Some(31601));

        // Each single failure makes it unavailable and is named; a
        // wrong implementation that ignores any probe fails here.
        let mut no_lib = inputs();
        no_lib.library_found = false;
        no_lib.kernel_check = None;
        let cap = assess(no_lib);
        assert!(!cap.available());
        assert!(matches!(
            cap.unavailable[..],
            [Unavailable::LibraryMissing { .. }]
        ));

        let mut bad_kernel = inputs();
        bad_kernel.kernel_check = Some(Err(-95));
        let cap = assess(bad_kernel);
        assert_eq!(
            cap.unavailable,
            vec![Unavailable::KernelCheckFailed { code: -95 }]
        );

        let mut unpriv = inputs();
        unpriv.privileged = false;
        let cap = assess(unpriv);
        assert_eq!(cap.unavailable, vec![Unavailable::InsufficientPrivilege]);

        // Multiple failures are all reported, not just the first.
        let mut many = inputs();
        many.library_found = false;
        many.kernel_check = None;
        many.privileged = false;
        assert_eq!(assess(many).unavailable.len(), 2);
    }

    #[test]
    fn assess_non_linux_short_circuits() {
        let mut mac = inputs();
        mac.linux = false;
        mac.os = "macos".into();
        let cap = assess(mac);
        assert_eq!(
            cap.unavailable,
            vec![Unavailable::NotLinux { os: "macos".into() }]
        );
        assert_eq!(cap.version, None);
    }

    #[test]
    fn cap_eff_parsing_and_sys_admin_bit() {
        let status = "Name:\tfleetr\nCapEff:\t000001ffffffffff\nCapBnd:\t000001ffffffffff\n";
        let mask = parse_cap_eff(status).expect("CapEff present");
        assert!(cap_eff_has_sys_admin(mask));
        // A mask with every bit except CAP_SYS_ADMIN (21) must not
        // count as privileged.
        let without = mask & !(1u64 << 21);
        assert!(!cap_eff_has_sys_admin(without));
        assert_eq!(parse_cap_eff("Name:\tfleetr\n"), None);
        assert_eq!(parse_cap_eff("CapEff:\tnot-hex\n"), None);
    }

    #[test]
    fn library_search_env_override_is_exclusive() {
        assert_eq!(
            library_search_paths(Some("/opt/criu/libcriu.so")),
            vec!["/opt/criu/libcriu.so".to_string()]
        );
        let default = library_search_paths(None);
        assert_eq!(default[0], "libcriu.so.2");
        assert!(default.iter().any(|p| p.contains("x86_64-linux-gnu")));
        assert!(default.iter().any(|p| p.contains("aarch64-linux-gnu")));
        // Empty override is no override.
        assert_eq!(library_search_paths(Some("")), default);
    }

    #[test]
    fn image_dir_is_private_inventoried_and_cleanup_is_guarded() {
        let dir = temp_dir("image");
        let image = ImageDir::create(&dir).expect("create");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "image dir holds process memory");
        }
        fs::write(dir.join("pages-1.img"), b"12345").unwrap();
        fs::write(dir.join("core-1.img"), b"123").unwrap();
        assert_eq!(
            image.inventory().unwrap(),
            vec![
                ("core-1.img".to_string(), 3),
                ("pages-1.img".to_string(), 5)
            ],
            "marker excluded, sorted"
        );
        assert_eq!(image.total_bytes().unwrap(), 8);

        // A second create over a non-empty dir refuses (stale images
        // must not mix with a new checkpoint).
        assert!(ImageDir::create(&dir).is_err());

        image.cleanup().expect("marked dir cleans up");
        assert!(!dir.exists());

        // Cleanup refuses an unmarked directory and leaves it intact.
        let other = temp_dir("unmarked");
        fs::create_dir_all(&other).unwrap();
        fs::write(other.join("keep.txt"), b"keep").unwrap();
        let unmarked = ImageDir {
            path: other.clone(),
        };
        assert!(unmarked.cleanup().is_err());
        assert!(other.join("keep.txt").exists());
        let _ = fs::remove_dir_all(&other);
    }

    #[test]
    fn dump_rejects_invalid_pid_before_touching_anything() {
        let dir = temp_dir("pid");
        let image = ImageDir::create(&dir).unwrap();
        for pid in [0, 1, -5] {
            assert!(matches!(
                dump(pid, &image, DumpOptions::default()),
                Err(CheckpointError::InvalidPid(p)) if p == pid
            ));
        }
        image.cleanup().unwrap();
    }

    #[test]
    fn unavailable_display_names_the_fix() {
        let missing = Unavailable::LibraryMissing {
            searched: vec!["libcriu.so.2".into()],
        }
        .to_string();
        assert!(missing.contains("FLEETR_LIBCRIU_PATH"), "{missing}");
        let priv_msg = Unavailable::InsufficientPrivilege.to_string();
        assert!(priv_msg.contains("CAP_SYS_ADMIN"), "{priv_msg}");
    }
}
