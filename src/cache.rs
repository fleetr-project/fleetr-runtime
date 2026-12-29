//! Content-addressed image cache, registry credentials, and pull policy
//! (fleetr-runtime#23).
//!
//! [`ImageCache`] stores pulled images under a state directory:
//!
//! ```text
//! <root>/blobs/sha256/<hex>     every blob once, keyed by digest
//! <root>/layouts/<manifest>/    OCI layout (index.json + hard links into blobs/)
//! <root>/rootfs/<manifest>/     unpacked rootfs, unpacked once per digest
//! <root>/images/<manifest>.json metadata: blob list, config, last use
//! <root>/refs/<hash>.json       normalized reference -> manifest digest
//! ```
//!
//! A second pull of a cached reference under [`PullPolicy::IfNotPresent`]
//! performs no network fetch at all; under [`PullPolicy::Always`] it
//! re-fetches the manifest (a tag may have moved) but reuses cached
//! blobs. Concurrent pulls of the same reference serialize on a
//! per-reference lock file, so two starts of the same image
//! deduplicate into one download and the second caller gets the cache
//! hit, while pulls of different references fetch in parallel; only
//! the short store mutation (lookup/touch, store, evict) serializes
//! on the global cache lock. A size cap evicts least-recently-used images,
//! never one the caller marks referenced (a running container's rootfs
//! is its overlay lower layer and must not disappear).
//!
//! Credentials come from a docker-style config file
//! (`{"auths": {"ghcr.io": {"auth": "<base64 user:password>"}}}`), found
//! via `$FLEETR_REGISTRY_CONFIG`, else `$DOCKER_CONFIG/config.json`, else
//! `~/.docker/config.json`. They answer the registry token challenge
//! (and a direct Basic challenge) in [`crate::registry`], and are never
//! sent over plaintext HTTP except to a loopback registry.
//!
//! The size cap covers the blob store plus every unpacked rootfs
//! tree, so a cache under its cap by blobs cannot still fill the disk
//! with `rootfs/` trees; a rootfs file hard-linked into the blob
//! store is counted once, as the blob. Per-reference lock files are
//! never deleted (see [`FileLock`]), so `locks/` grows by one small
//! file per reference ever pulled, the same order as the `refs/`
//! index.

use crate::oci::{self, ImageConfig};
use crate::registry::{pull_impl, ImageReference, PullError, Transport};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Whether a start may use the cache or must talk to the registry
/// (the `imagePullPolicy` equivalent; the adapter reads it from
/// `$FLEETR_IMAGE_PULL_POLICY`, defaulting to `IfNotPresent`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PullPolicy {
    /// Always re-fetch the manifest; cached blobs are still reused.
    Always,
    /// Use the cache when the reference is present; pull on a miss.
    #[default]
    IfNotPresent,
    /// Use the cache only; a miss is [`PullError::NotInCache`].
    Never,
}

impl PullPolicy {
    pub fn parse(input: &str) -> Result<Self, PullError> {
        match input.trim().to_ascii_lowercase().as_str() {
            "always" => Ok(PullPolicy::Always),
            "if-not-present" => Ok(PullPolicy::IfNotPresent),
            "never" => Ok(PullPolicy::Never),
            other => Err(PullError::InvalidReference(format!(
                "pull policy {other:?} must be always, if-not-present, or never"
            ))),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            PullPolicy::Always => "always",
            PullPolicy::IfNotPresent => "if-not-present",
            PullPolicy::Never => "never",
        }
    }
}

/// Username/password for one registry. The password is only ever put in
/// an `Authorization: Basic` header to that registry's token endpoint
/// (or the registry itself on a direct Basic challenge), over HTTPS or
/// loopback HTTP; it is never logged or written to the cache.
#[derive(Clone, PartialEq, Eq)]
pub struct RegistryCredentials {
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for RegistryCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never let a password reach a log line through {:?}.
        f.debug_struct("RegistryCredentials")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

impl RegistryCredentials {
    pub fn new(username: String, password: String) -> Result<Self, PullError> {
        if username.is_empty()
            || username.contains(':')
            || username.chars().any(char::is_control)
            || password.chars().any(char::is_control)
        {
            return Err(PullError::Auth(
                "registry credentials are malformed (empty or control characters)".to_owned(),
            ));
        }
        Ok(RegistryCredentials { username, password })
    }

    pub(crate) fn basic_authorization(&self) -> String {
        format!(
            "Basic {}",
            base64_encode(format!("{}:{}", self.username, self.password).as_bytes())
        )
    }
}

/// Parsed docker-style registry config (`~/.docker/config.json` shape).
#[derive(Debug, Default)]
pub struct DockerConfig {
    auths: BTreeMap<String, RegistryCredentials>,
}

impl DockerConfig {
    pub fn load(path: &Path) -> Result<Self, PullError> {
        let bytes = std::fs::read(path).map_err(|e| {
            PullError::Io(std::io::Error::new(
                e.kind(),
                format!("reading registry config {}: {e}", path.display()),
            ))
        })?;
        Self::from_json(&bytes)
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, PullError> {
        let value: serde_json::Value = serde_json::from_slice(bytes)
            .map_err(|e| PullError::Auth(format!("registry config is not valid JSON: {e}")))?;
        let mut auths = BTreeMap::new();
        if let Some(entries) = value["auths"].as_object() {
            for (registry, entry) in entries {
                let credentials = if let Some(auth) = entry["auth"].as_str() {
                    let decoded = base64_decode(auth).ok_or_else(|| {
                        PullError::Auth(format!(
                            "registry config auth for {registry:?} is not valid base64"
                        ))
                    })?;
                    let text = String::from_utf8(decoded).map_err(|_| {
                        PullError::Auth(format!(
                            "registry config auth for {registry:?} is not UTF-8"
                        ))
                    })?;
                    let (username, password) = text.split_once(':').ok_or_else(|| {
                        PullError::Auth(format!(
                            "registry config auth for {registry:?} is not user:password"
                        ))
                    })?;
                    RegistryCredentials::new(username.to_owned(), password.to_owned())?
                } else if let (Some(username), Some(password)) =
                    (entry["username"].as_str(), entry["password"].as_str())
                {
                    RegistryCredentials::new(username.to_owned(), password.to_owned())?
                } else {
                    // identitytoken-only and credential-helper entries are
                    // not usable by this client; skip them so one such
                    // entry does not break the usable ones.
                    continue;
                };
                auths.insert(normalize_config_registry(registry), credentials);
            }
        }
        Ok(DockerConfig { auths })
    }

    /// Credentials for `registry` (as parsed in an [`ImageReference`]),
    /// matching docker's key spellings (`https://index.docker.io/v1/`
    /// means `docker.io`).
    pub fn credentials_for(&self, registry: &str) -> Option<&RegistryCredentials> {
        self.auths.get(&normalize_config_registry(registry))
    }

    /// Where the config file is looked for: `$FLEETR_REGISTRY_CONFIG`,
    /// else `$DOCKER_CONFIG/config.json`, else `~/.docker/config.json`.
    pub fn default_path() -> Option<PathBuf> {
        if let Some(path) = std::env::var_os("FLEETR_REGISTRY_CONFIG") {
            return Some(PathBuf::from(path));
        }
        if let Some(dir) = std::env::var_os("DOCKER_CONFIG") {
            return Some(PathBuf::from(dir).join("config.json"));
        }
        std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".docker/config.json"))
    }

    /// Load [`Self::default_path`] if it exists. A path named explicitly
    /// by `$FLEETR_REGISTRY_CONFIG` must exist (a typo there would
    /// otherwise silently degrade to anonymous pull); the conventional
    /// locations are optional. A present but malformed file is an error
    /// either way, so a broken config is visible, not ignored.
    pub fn load_default() -> Result<Option<Self>, PullError> {
        let Some(path) = Self::default_path() else {
            return Ok(None);
        };
        if std::env::var_os("FLEETR_REGISTRY_CONFIG").is_some() || path.exists() {
            Ok(Some(Self::load(&path)?))
        } else {
            Ok(None)
        }
    }
}

/// Docker config keys are URLs for some registries
/// (`https://index.docker.io/v1/`) and bare hosts for others
/// (`ghcr.io`); normalize both sides of the lookup the same way.
fn normalize_config_registry(registry: &str) -> String {
    let host = registry
        .strip_prefix("https://")
        .or_else(|| registry.strip_prefix("http://"))
        .unwrap_or(registry);
    let host = host.split('/').next().unwrap_or(host);
    match host {
        "index.docker.io" | "registry-1.docker.io" => "docker.io".to_owned(),
        other => other.to_owned(),
    }
}

/// An image present in the cache, ready to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedImage {
    pub manifest_digest: String,
    /// OCI layout for the image (hard links into the blob store).
    pub layout_dir: PathBuf,
    /// Unpacked rootfs, shared read-only by every container of the image.
    pub rootfs: PathBuf,
    pub config: ImageConfig,
    pub skipped_special_files: usize,
    /// True when no network fetch happened (policy hit).
    pub from_cache: bool,
}

#[derive(Debug, Clone)]
struct Metadata {
    manifest_digest: String,
    blobs: Vec<String>,
    last_used: u64,
    config: ImageConfig,
    skipped_special_files: usize,
}

/// The content-addressed image cache rooted at one state directory.
#[derive(Debug, Clone)]
pub struct ImageCache {
    root: PathBuf,
    max_bytes: Option<u64>,
}

impl ImageCache {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        ImageCache {
            root: root.into(),
            max_bytes: None,
        }
    }

    /// Cap the cache (blob store plus unpacked rootfs trees) at
    /// `max_bytes`; eviction runs after every store (see
    /// [`Self::evict`]).
    pub fn with_max_bytes(mut self, max_bytes: Option<u64>) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn blob_path(&self, digest: &str) -> PathBuf {
        self.root
            .join("blobs/sha256")
            .join(digest.strip_prefix("sha256:").unwrap_or(digest))
    }

    fn layout_dir(&self, manifest_digest: &str) -> PathBuf {
        self.root.join("layouts").join(
            manifest_digest
                .strip_prefix("sha256:")
                .unwrap_or(manifest_digest),
        )
    }

    fn rootfs_dir(&self, manifest_digest: &str) -> PathBuf {
        self.root.join("rootfs").join(
            manifest_digest
                .strip_prefix("sha256:")
                .unwrap_or(manifest_digest),
        )
    }

    fn metadata_path(&self, manifest_digest: &str) -> PathBuf {
        self.root.join("images").join(format!(
            "{}.json",
            manifest_digest
                .strip_prefix("sha256:")
                .unwrap_or(manifest_digest)
        ))
    }

    fn ref_path(&self, reference: &ImageReference) -> PathBuf {
        let hash = oci::digest(reference.to_string().as_bytes());
        self.root
            .join("refs")
            .join(format!("{}.json", &hash["sha256:".len()..]))
    }

    /// Lock file serializing pulls of one reference. Keyed by the same
    /// reference hash as [`Self::ref_path`], so the same reference
    /// always contends on the same file across processes.
    fn pull_lock_path(&self, reference: &ImageReference) -> PathBuf {
        let hash = oci::digest(reference.to_string().as_bytes());
        self.root
            .join("locks")
            .join(format!("pull-{}.lock", &hash["sha256:".len()..]))
    }

    /// The global store lock, held only around cache mutations
    /// (lookup/touch, store, evict), never around a network fetch.
    fn store_lock(&self) -> Result<FileLock, PullError> {
        FileLock::acquire(&self.root.join("locks").join("cache.lock"))
    }

    /// The cached image for `reference`, if a complete one is present.
    /// No network, no last-use update.
    pub fn lookup(&self, reference: &ImageReference) -> Option<CachedImage> {
        let manifest_digest = self.read_ref(reference)?;
        let metadata = self.read_metadata(&manifest_digest)?;
        self.complete_image(&metadata, true)
    }

    /// Make `reference` present in the cache under `policy`, pulling
    /// through `transport` when the policy requires it, and return the
    /// image ready to run. `referenced` holds manifest digests that
    /// eviction must never remove (running containers); the ensured
    /// image is protected for this call as well.
    pub fn ensure(
        &self,
        transport: &dyn Transport,
        reference: &ImageReference,
        policy: PullPolicy,
        credentials: Option<&RegistryCredentials>,
        referenced: &BTreeSet<String>,
    ) -> Result<CachedImage, PullError> {
        self.ensure_at(
            transport,
            reference,
            policy,
            credentials,
            referenced,
            now_secs(),
        )
    }

    fn ensure_at(
        &self,
        transport: &dyn Transport,
        reference: &ImageReference,
        policy: PullPolicy,
        credentials: Option<&RegistryCredentials>,
        referenced: &BTreeSet<String>,
        now: u64,
    ) -> Result<CachedImage, PullError> {
        std::fs::create_dir_all(&self.root)?;
        // Serialize pulls of this reference for the whole call: a
        // concurrent same-reference caller waits, then observes the
        // completed entry as a cache hit instead of fetching again.
        // Different references hold different locks and fetch in
        // parallel.
        let _pull_lock = FileLock::acquire(&self.pull_lock_path(reference))?;
        if policy != PullPolicy::Always {
            // Lookup + touch mutate shared metadata, so they take the
            // global store lock; the fetch below does not.
            let _store_lock = self.store_lock()?;
            if let Some(image) = self.lookup(reference) {
                self.touch(&image.manifest_digest, now)?;
                return Ok(image);
            }
            if policy == PullPolicy::Never {
                return Err(PullError::NotInCache(format!(
                    "{reference} (pull policy never)"
                )));
            }
        }
        // Pull into a temp layout, reusing blobs already in the store.
        let tmp = self.root.join(format!(
            ".tmp-pull-{}-{}",
            std::process::id(),
            unique_counter()
        ));
        let pulled = pull_impl(
            transport,
            reference,
            &tmp,
            "linux",
            host_arch(),
            credentials,
            Some(&|digest: &str| {
                self.open_verified_blob(digest)
                    .map(|file| Box::new(file) as Box<dyn Read>)
            }),
        );
        let pulled = match pulled {
            Ok(pulled) => pulled,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&tmp);
                return Err(e);
            }
        };
        // Storing mutates the shared blob store, layouts, rootfs trees
        // and metadata (two references can resolve to one manifest),
        // so it serializes on the global store lock, as does eviction.
        let _store_lock = self.store_lock()?;
        let stored = self.store(&tmp, reference, &pulled.manifest_digest, &pulled.blobs, now);
        let _ = std::fs::remove_dir_all(&tmp);
        let image = stored?;
        let mut protected = referenced.clone();
        protected.insert(image.manifest_digest.clone());
        self.evict_locked(&protected)?;
        Ok(image)
    }

    /// Evict least-recently-used images until the cache (blob store
    /// plus unpacked rootfs trees) fits the cap, never touching
    /// `referenced` manifest digests. A blob shared
    /// with a remaining image is kept. Returns the evicted manifest
    /// digests, oldest first. Without a cap this does nothing.
    pub fn evict(&self, referenced: &BTreeSet<String>) -> Result<Vec<String>, PullError> {
        std::fs::create_dir_all(&self.root)?;
        let _lock = self.store_lock()?;
        self.evict_locked(referenced)
    }

    fn evict_locked(&self, referenced: &BTreeSet<String>) -> Result<Vec<String>, PullError> {
        let Some(max_bytes) = self.max_bytes else {
            return Ok(Vec::new());
        };
        let mut evicted = Vec::new();
        while self.cache_bytes()? > max_bytes {
            let mut images = self.all_metadata()?;
            images.sort_by_key(|m| m.last_used);
            let Some(victim) = images
                .iter()
                .find(|m| !referenced.contains(&m.manifest_digest))
            else {
                break; // everything left is referenced; over cap is correct
            };
            let victim = victim.manifest_digest.clone();
            self.remove_image(&victim)?;
            evicted.push(victim);
        }
        Ok(evicted)
    }

    /// Move a freshly pulled layout into the store: blobs into the CAS,
    /// layout as hard links, rootfs unpacked once per manifest digest,
    /// metadata and the reference index written last (their presence is
    /// what makes the image a cache hit).
    fn store(
        &self,
        tmp_layout: &Path,
        reference: &ImageReference,
        manifest_digest: &str,
        blobs: &[String],
        now: u64,
    ) -> Result<CachedImage, PullError> {
        std::fs::create_dir_all(self.root.join("blobs/sha256"))?;
        for digest in blobs {
            let target = self.blob_path(digest);
            // A present blob that no longer hashes to its digest is
            // corrupt and gets replaced by the verified download.
            if self.open_verified_blob(digest).is_none() {
                let source = tmp_layout
                    .join("blobs/sha256")
                    .join(&digest["sha256:".len()..]);
                if std::fs::rename(&source, &target).is_err()
                    && self.open_verified_blob(digest).is_none()
                {
                    std::fs::copy(&source, &target)?;
                }
            }
        }
        let layout_dir = self.layout_dir(manifest_digest);
        // Rebuilt on every store: hard links must follow a healed blob,
        // not keep pointing at the corrupt inode it replaced.
        {
            let tmp = self.root.join(format!(
                ".tmp-layout-{}-{}",
                std::process::id(),
                unique_counter()
            ));
            std::fs::create_dir_all(tmp.join("blobs/sha256"))?;
            for digest in blobs {
                let hex = &digest["sha256:".len()..];
                let link = tmp.join("blobs/sha256").join(hex);
                if std::fs::hard_link(self.blob_path(digest), &link).is_err() {
                    std::fs::copy(self.blob_path(digest), &link)?;
                }
            }
            std::fs::copy(tmp_layout.join("oci-layout"), tmp.join("oci-layout"))?;
            std::fs::copy(tmp_layout.join("index.json"), tmp.join("index.json"))?;
            std::fs::create_dir_all(self.root.join("layouts"))?;
            let _ = std::fs::remove_dir_all(&layout_dir);
            if std::fs::rename(&tmp, &layout_dir).is_err() {
                let _ = std::fs::remove_dir_all(&tmp);
                if !layout_dir.join("index.json").exists() {
                    return Err(PullError::Io(std::io::Error::other(format!(
                        "storing layout {} failed",
                        layout_dir.display()
                    ))));
                }
            }
        }
        let rootfs = self.rootfs_dir(manifest_digest);
        let (config, skipped) = if rootfs.exists() {
            match self.read_metadata(manifest_digest) {
                Some(metadata) => (metadata.config, metadata.skipped_special_files),
                // Rootfs without metadata (crash between the two):
                // re-unpack to a temp tree just to recover the config.
                None => {
                    let probe = self.root.join(format!(
                        ".tmp-probe-{}-{}",
                        std::process::id(),
                        unique_counter()
                    ));
                    let unpacked = oci::unpack_layout(&layout_dir, &probe)
                        .map_err(|e| PullError::Io(std::io::Error::new(e.kind(), e.to_string())))?;
                    let _ = std::fs::remove_dir_all(&probe);
                    (unpacked.config, unpacked.skipped_special_files)
                }
            }
        } else {
            let tmp = self.root.join(format!(
                ".tmp-rootfs-{}-{}",
                std::process::id(),
                unique_counter()
            ));
            std::fs::create_dir_all(self.root.join("rootfs"))?;
            let unpacked = oci::unpack_layout(&layout_dir, &tmp)
                .map_err(|e| PullError::Io(std::io::Error::new(e.kind(), e.to_string())))?;
            if std::fs::rename(&tmp, &rootfs).is_err() && !rootfs.exists() {
                let _ = std::fs::remove_dir_all(&tmp);
                return Err(PullError::Io(std::io::Error::other(format!(
                    "storing rootfs {} failed",
                    rootfs.display()
                ))));
            }
            let _ = std::fs::remove_dir_all(&tmp);
            (unpacked.config, unpacked.skipped_special_files)
        };
        let metadata = Metadata {
            manifest_digest: manifest_digest.to_owned(),
            blobs: blobs.to_vec(),
            last_used: now,
            config: config.clone(),
            skipped_special_files: skipped,
        };
        self.write_metadata(&metadata)?;
        std::fs::create_dir_all(self.root.join("refs"))?;
        write_json_atomic(
            &self.ref_path(reference),
            &serde_json::json!({
                "reference": reference.to_string(),
                "manifest_digest": manifest_digest,
            }),
        )?;
        Ok(CachedImage {
            manifest_digest: manifest_digest.to_owned(),
            layout_dir,
            rootfs,
            config,
            skipped_special_files: skipped,
            from_cache: false,
        })
    }

    fn complete_image(&self, metadata: &Metadata, from_cache: bool) -> Option<CachedImage> {
        let layout_dir = self.layout_dir(&metadata.manifest_digest);
        let rootfs = self.rootfs_dir(&metadata.manifest_digest);
        if !layout_dir.join("index.json").exists() || !rootfs.exists() {
            return None;
        }
        if !metadata.blobs.iter().all(|d| self.blob_path(d).exists()) {
            return None;
        }
        Some(CachedImage {
            manifest_digest: metadata.manifest_digest.clone(),
            layout_dir,
            rootfs,
            config: metadata.config.clone(),
            skipped_special_files: metadata.skipped_special_files,
            from_cache,
        })
    }

    /// A cached blob's bytes, only when they still hash to the digest
    /// that names them; a corrupt blob is a cache miss and gets
    /// re-fetched (and overwritten) instead of failing the pull.
    /// Opens a cached blob after verifying its digest by streaming it
    /// through the hasher, so reusing a large layer never holds it in
    /// memory whole (fleetr-runtime#53). A corrupt entry is a miss, so
    /// the caller refetches it.
    fn open_verified_blob(&self, digest: &str) -> Option<std::fs::File> {
        use sha2::{Digest as _, Sha256};
        let mut file = std::fs::File::open(self.blob_path(digest)).ok()?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = file.read(&mut buf).ok()?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let actual = format!(
            "sha256:{}",
            hasher
                .finalize()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        if actual != digest {
            return None;
        }
        std::fs::File::open(self.blob_path(digest)).ok()
    }

    fn read_ref(&self, reference: &ImageReference) -> Option<String> {
        let bytes = std::fs::read(self.ref_path(reference)).ok()?;
        let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        // The file name is a hash of the reference; verify the contents
        // name the same reference so a hash collision or a hand-edited
        // index cannot serve the wrong image.
        if value["reference"].as_str()? != reference.to_string() {
            return None;
        }
        value["manifest_digest"].as_str().map(str::to_owned)
    }

    fn read_metadata(&self, manifest_digest: &str) -> Option<Metadata> {
        let bytes = std::fs::read(self.metadata_path(manifest_digest)).ok()?;
        let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        let strings = |v: &serde_json::Value| -> Vec<String> {
            v.as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|s| s.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default()
        };
        Some(Metadata {
            manifest_digest: value["manifest_digest"].as_str()?.to_owned(),
            blobs: strings(&value["blobs"]),
            last_used: value["last_used"].as_u64().unwrap_or(0),
            config: ImageConfig {
                entrypoint: strings(&value["config"]["entrypoint"]),
                cmd: strings(&value["config"]["cmd"]),
                env: strings(&value["config"]["env"]),
                working_dir: value["config"]["working_dir"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
            },
            skipped_special_files: value["skipped_special_files"].as_u64().unwrap_or(0) as usize,
        })
    }

    fn write_metadata(&self, metadata: &Metadata) -> Result<(), PullError> {
        std::fs::create_dir_all(self.root.join("images"))?;
        write_json_atomic(
            &self.metadata_path(&metadata.manifest_digest),
            &serde_json::json!({
                "manifest_digest": metadata.manifest_digest,
                "blobs": metadata.blobs,
                "last_used": metadata.last_used,
                "skipped_special_files": metadata.skipped_special_files,
                "config": {
                    "entrypoint": metadata.config.entrypoint,
                    "cmd": metadata.config.cmd,
                    "env": metadata.config.env,
                    "working_dir": metadata.config.working_dir,
                },
            }),
        )
    }

    fn touch(&self, manifest_digest: &str, now: u64) -> Result<(), PullError> {
        if let Some(mut metadata) = self.read_metadata(manifest_digest) {
            metadata.last_used = now;
            self.write_metadata(&metadata)?;
        }
        Ok(())
    }

    fn all_metadata(&self) -> Result<Vec<Metadata>, PullError> {
        let mut out = Vec::new();
        let dir = self.root.join("images");
        if !dir.exists() {
            return Ok(out);
        }
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some(hex) = name.strip_suffix(".json") {
                if let Some(metadata) = self.read_metadata(&format!("sha256:{hex}")) {
                    out.push(metadata);
                }
            }
        }
        Ok(out)
    }

    fn blob_store_bytes(&self) -> Result<u64, PullError> {
        let dir = self.root.join("blobs/sha256");
        if !dir.exists() {
            return Ok(0);
        }
        let mut total: u64 = 0;
        for entry in std::fs::read_dir(&dir)? {
            // Saturating: file lengths are image-controlled (sparse
            // files), so the sum can exceed u64::MAX; wrapping would
            // make an over-cap cache look under cap.
            total = total.saturating_add(entry?.metadata().map(|m| m.len()).unwrap_or(0));
        }
        Ok(total)
    }

    /// Total bytes the cap bounds: the blob store plus every unpacked
    /// rootfs tree under `rootfs/`. A rootfs file hard-linked into
    /// the blob store (same device and inode as a blob) is already
    /// counted as that blob and is not counted again; likewise a file
    /// hard-linked from two rootfs trees (or twice in one) counts
    /// once, matching the disk it actually occupies. Walking the
    /// trees at eviction time keeps the accounting correct for caches
    /// written before rootfs trees were counted, with no metadata
    /// migration.
    fn cache_bytes(&self) -> Result<u64, PullError> {
        use std::os::unix::fs::MetadataExt;
        let mut total = self.blob_store_bytes()?;
        // Inodes already counted: every blob, then each rootfs file
        // as it is counted.
        let mut counted: BTreeSet<(u64, u64)> = BTreeSet::new();
        let blobs = self.root.join("blobs/sha256");
        if blobs.exists() {
            for entry in std::fs::read_dir(&blobs)? {
                if let Ok(metadata) = entry?.metadata() {
                    counted.insert((metadata.dev(), metadata.ino()));
                }
            }
        }
        let rootfs = self.root.join("rootfs");
        if !rootfs.exists() {
            return Ok(total);
        }
        let mut stack = vec![rootfs];
        while let Some(dir) = stack.pop() {
            // Skip a subdirectory that cannot be read instead of
            // failing eviction: the unpacker applies image directory
            // modes verbatim, so a mode-000 directory in a layer
            // would otherwise make evict() (and ensure() after a
            // successful store) fail for a non-root agent. The
            // unreadable subtree is undercounted, which only delays
            // its eviction.
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let Ok(metadata) = entry.metadata() else {
                    continue;
                };
                // DirEntry::metadata does not follow symlinks, so a
                // symlinked directory is counted as a symlink, never
                // walked into.
                if metadata.is_dir() {
                    stack.push(entry.path());
                } else if metadata.is_file() {
                    if counted.insert((metadata.dev(), metadata.ino())) {
                        // Saturating, as in blob_store_bytes: sparse
                        // rootfs files can sum past u64::MAX.
                        total = total.saturating_add(metadata.len());
                    }
                } else if metadata.file_type().is_symlink() {
                    total = total.saturating_add(metadata.len());
                }
            }
        }
        Ok(total)
    }

    fn remove_image(&self, manifest_digest: &str) -> Result<(), PullError> {
        let _ = std::fs::remove_dir_all(self.layout_dir(manifest_digest));
        let _ = std::fs::remove_dir_all(self.rootfs_dir(manifest_digest));
        let _ = std::fs::remove_file(self.metadata_path(manifest_digest));
        // Reference index entries pointing at the evicted image go too,
        // so the next start pulls instead of hitting a dangling ref.
        let refs = self.root.join("refs");
        if refs.exists() {
            for entry in std::fs::read_dir(&refs)?.flatten() {
                if let Ok(bytes) = std::fs::read(entry.path()) {
                    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                        if value["manifest_digest"].as_str() == Some(manifest_digest) {
                            let _ = std::fs::remove_file(entry.path());
                        }
                    }
                }
            }
        }
        // Blobs no remaining image references are unreferenced garbage.
        let kept: BTreeSet<String> = self
            .all_metadata()?
            .into_iter()
            .flat_map(|m| m.blobs)
            .collect();
        let dir = self.root.join("blobs/sha256");
        if dir.exists() {
            for entry in std::fs::read_dir(&dir)?.flatten() {
                let digest = format!("sha256:{}", entry.file_name().to_string_lossy());
                if !kept.contains(&digest) {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }
        Ok(())
    }
}

fn host_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn unique_counter() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    COUNTER.fetch_add(1, Ordering::Relaxed)
}

fn write_json_atomic(path: &Path, value: &serde_json::Value) -> Result<(), PullError> {
    let tmp = path.with_extension(format!(
        "json.tmp-{}-{}",
        std::process::id(),
        unique_counter()
    ));
    let mut file = std::fs::File::create(&tmp)?;
    file.write_all(&serde_json::to_vec(value)?)?;
    file.sync_all()?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Cross-process lock: an OS advisory lock (`flock`) on one lock file
/// (`cache.lock` for the global store lock, `pull-<hash>.lock` per
/// reference). Waiters block until the holder finishes, however long
/// a pull takes, so concurrent starts of the same image always
/// deduplicate instead of timing out. The kernel releases the lock
/// if the holder crashes, so no stale-takeover heuristic is needed —
/// and the lock file itself is never deleted: unlinking it would let
/// a waiter lock a fresh inode while the holder still holds the old
/// one.
struct FileLock {
    _file: std::fs::File,
}

impl FileLock {
    fn acquire(path: &Path) -> Result<Self, PullError> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(path)?;
        file.lock()?;
        Ok(FileLock { _file: file })
    }
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub(crate) fn base64_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(BASE64[(n >> 18) as usize & 63] as char);
        out.push(BASE64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            BASE64[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            BASE64[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let input = input.trim().trim_end_matches('=');
    let mut out = Vec::new();
    let mut acc: u32 = 0;
    let mut bits = 0;
    for byte in input.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | value as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    // Leftover bits must be zero padding, not a truncated character.
    if bits >= 6 || (acc & ((1 << bits) - 1)) != 0 {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::Response;
    use std::collections::VecDeque;
    use std::sync::Mutex;
    use std::time::Duration;

    type Recorded = (String, Vec<(String, String)>);

    /// Rendezvous for manifest fetches: the first arrival waits until
    /// a second arrives (both inside the fetch section at once) or a
    /// timeout, so a lock that serializes different images fails the
    /// test instead of deadlocking it.
    struct ManifestGate {
        state: Mutex<(usize, bool, bool)>, // arrivals, released by both, first timed out
        condvar: std::sync::Condvar,
    }

    impl ManifestGate {
        fn new() -> Self {
            ManifestGate {
                state: Mutex::new((0, false, false)),
                condvar: std::sync::Condvar::new(),
            }
        }
        fn arrive(&self) {
            let mut state = self.state.lock().unwrap();
            state.0 += 1;
            if state.2 {
                return; // first already timed out alone; do not wait again
            }
            if state.0 >= 2 {
                state.1 = true;
                self.condvar.notify_all();
                return;
            }
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while !state.1 {
                let Some(remaining) = deadline.checked_duration_since(std::time::Instant::now())
                else {
                    // Timed out alone: serialized. A later arrival
                    // must not retroactively count as parallel.
                    state.2 = true;
                    return;
                };
                state = self.condvar.wait_timeout(state, remaining).unwrap().0;
            }
        }
        fn released_by_both(&self) -> bool {
            self.state.lock().unwrap().1
        }
    }

    struct Fixture {
        routes: Mutex<BTreeMap<String, VecDeque<Response>>>,
        requests: Mutex<Vec<Recorded>>,
        delay: Duration,
        manifest_gate: Option<std::sync::Arc<ManifestGate>>,
    }

    impl Fixture {
        fn new() -> Self {
            Fixture {
                routes: Mutex::new(BTreeMap::new()),
                requests: Mutex::new(Vec::new()),
                delay: Duration::ZERO,
                manifest_gate: None,
            }
        }
        fn route(&self, url: &str, response: Response) {
            self.routes
                .lock()
                .unwrap()
                .entry(url.to_owned())
                .or_default()
                .push_back(response);
        }
        fn count(&self, url_part: &str) -> usize {
            self.requests
                .lock()
                .unwrap()
                .iter()
                .filter(|(url, _)| url.contains(url_part))
                .count()
        }
        fn header_sent(&self, url_part: &str, name: &str) -> Option<String> {
            self.requests
                .lock()
                .unwrap()
                .iter()
                .rev()
                .find_map(|(url, headers)| {
                    if url.contains(url_part) {
                        headers
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case(name))
                            .map(|(_, v)| v.clone())
                    } else {
                        None
                    }
                })
        }
    }

    impl Transport for Fixture {
        fn get(&self, url: &str, headers: &[(String, String)]) -> Result<Response, PullError> {
            if let Some(gate) = &self.manifest_gate {
                if url.contains("/manifests/") {
                    gate.arrive();
                }
            }
            if !self.delay.is_zero() {
                std::thread::sleep(self.delay);
            }
            self.requests
                .lock()
                .unwrap()
                .push((url.to_owned(), headers.to_vec()));
            self.routes
                .lock()
                .unwrap()
                .get_mut(url)
                .and_then(VecDeque::pop_front)
                .ok_or_else(|| PullError::Network(format!("fixture has no route for {url}")))
        }
    }

    fn ok(body: Vec<u8>) -> Response {
        Response {
            status: 200,
            headers: vec![],
            body,
        }
    }

    /// One-file image; same `layer` bytes with a different entrypoint
    /// gives two images sharing the layer blob.
    fn image_parts(layer: &[u8], entrypoint: &str) -> [(String, Vec<u8>); 3] {
        let config = serde_json::to_vec(&serde_json::json!({
            "architecture": "amd64",
            "os": "linux",
            "config": { "Entrypoint": [entrypoint] },
            "rootfs": { "type": "layers", "diff_ids": [oci::digest(layer)] },
        }))
        .unwrap();
        let manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": oci::MANIFEST_MEDIA_TYPE,
            "config": {
                "mediaType": oci::CONFIG_MEDIA_TYPE,
                "digest": oci::digest(&config),
                "size": config.len(),
            },
            "layers": [{
                "mediaType": oci::LAYER_MEDIA_TYPE,
                "digest": oci::digest(layer),
                "size": layer.len(),
            }],
        }))
        .unwrap();
        [
            (oci::digest(&manifest), manifest),
            (oci::digest(&config), config),
            (oci::digest(layer), layer.to_vec()),
        ]
    }

    fn route_image(fixture: &Fixture, repo: &str, parts: &[(String, Vec<u8>); 3]) {
        let base = format!("https://ghcr.io/v2/{repo}");
        fixture.route(&format!("{base}/manifests/latest"), ok(parts[0].1.clone()));
        fixture.route(
            &format!("{base}/blobs/{}", parts[1].0),
            ok(parts[1].1.clone()),
        );
        fixture.route(
            &format!("{base}/blobs/{}", parts[2].0),
            ok(parts[2].1.clone()),
        );
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "fleetr-runtime-cache-test-{}-{tag}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn reference(repo: &str) -> ImageReference {
        ImageReference::parse(&format!("ghcr.io/{repo}")).unwrap()
    }

    #[test]
    fn second_pull_if_not_present_performs_no_network_fetch() {
        let fixture = Fixture::new();
        let layer = oci::single_file_tar("hello", b"hi\n").unwrap();
        let parts = image_parts(&layer, "/hello");
        route_image(&fixture, "owner/app", &parts);
        let dir = temp_dir("hit");
        let cache = ImageCache::new(dir.join("cache"));
        let reference = reference("owner/app");
        let first = cache
            .ensure(
                &fixture,
                &reference,
                PullPolicy::IfNotPresent,
                None,
                &BTreeSet::new(),
            )
            .unwrap();
        assert!(!first.from_cache);
        assert_eq!(first.manifest_digest, parts[0].0);
        assert!(first.rootfs.join("hello").exists());
        assert_eq!(first.config.entrypoint, vec!["/hello".to_owned()]);
        let requests = fixture.count("ghcr.io");
        assert_eq!(requests, 3, "manifest + config + layer");

        // No routes remain: any fetch would fail the fixture, and the
        // request count proves none was attempted.
        let second = cache
            .ensure(
                &fixture,
                &reference,
                PullPolicy::IfNotPresent,
                None,
                &BTreeSet::new(),
            )
            .unwrap();
        assert!(second.from_cache);
        assert_eq!(second.manifest_digest, first.manifest_digest);
        assert_eq!(second.rootfs, first.rootfs);
        assert_eq!(fixture.count("ghcr.io"), requests);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn always_refetches_manifest_but_reuses_cached_blobs() {
        let fixture = Fixture::new();
        let layer = oci::single_file_tar("hello", b"hi\n").unwrap();
        let parts = image_parts(&layer, "/hello");
        route_image(&fixture, "owner/app", &parts);
        // Second manifest route only; blobs must come from the cache.
        fixture.route(
            "https://ghcr.io/v2/owner/app/manifests/latest",
            ok(parts[0].1.clone()),
        );
        let dir = temp_dir("always");
        let cache = ImageCache::new(dir.join("cache"));
        let reference = reference("owner/app");
        cache
            .ensure(
                &fixture,
                &reference,
                PullPolicy::Always,
                None,
                &BTreeSet::new(),
            )
            .unwrap();
        let second = cache
            .ensure(
                &fixture,
                &reference,
                PullPolicy::Always,
                None,
                &BTreeSet::new(),
            )
            .unwrap();
        assert!(!second.from_cache);
        assert_eq!(fixture.count("/manifests/"), 2);
        assert_eq!(
            fixture.count("/blobs/"),
            2,
            "config + layer, first pull only"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn never_miss_is_not_in_cache_and_never_hit_needs_no_network() {
        let fixture = Fixture::new();
        let dir = temp_dir("never");
        let cache = ImageCache::new(dir.join("cache"));
        let reference = reference("owner/app");
        let err = cache
            .ensure(
                &fixture,
                &reference,
                PullPolicy::Never,
                None,
                &BTreeSet::new(),
            )
            .unwrap_err();
        assert!(matches!(err, PullError::NotInCache(_)), "{err}");
        assert_eq!(fixture.count("ghcr.io"), 0);

        let layer = oci::single_file_tar("hello", b"hi\n").unwrap();
        route_image(&fixture, "owner/app", &image_parts(&layer, "/hello"));
        cache
            .ensure(
                &fixture,
                &reference,
                PullPolicy::IfNotPresent,
                None,
                &BTreeSet::new(),
            )
            .unwrap();
        let hit = cache
            .ensure(
                &fixture,
                &reference,
                PullPolicy::Never,
                None,
                &BTreeSet::new(),
            )
            .unwrap();
        assert!(hit.from_cache);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_pulls_of_the_same_image_deduplicate() {
        let mut fixture = Fixture::new();
        fixture.delay = Duration::from_millis(50);
        let layer = oci::single_file_tar("hello", b"hi\n").unwrap();
        route_image(&fixture, "owner/app", &image_parts(&layer, "/hello"));
        let dir = temp_dir("concurrent");
        let cache = ImageCache::new(dir.join("cache"));
        let reference = reference("owner/app");
        let (a, b) = std::thread::scope(|scope| {
            let first = scope.spawn(|| {
                cache.ensure(
                    &fixture,
                    &reference,
                    PullPolicy::IfNotPresent,
                    None,
                    &BTreeSet::new(),
                )
            });
            let second = scope.spawn(|| {
                cache.ensure(
                    &fixture,
                    &reference,
                    PullPolicy::IfNotPresent,
                    None,
                    &BTreeSet::new(),
                )
            });
            (first.join().unwrap(), second.join().unwrap())
        });
        let (a, b) = (a.unwrap(), b.unwrap());
        assert_eq!(a.manifest_digest, b.manifest_digest);
        assert_ne!(a.from_cache, b.from_cache, "exactly one pull, one hit");
        assert_eq!(fixture.count("/manifests/"), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_pulls_of_different_images_fetch_in_parallel() {
        // The gate releases only when both manifest fetches are in
        // flight at once; under the old single global pull lock the
        // first pull would wait out the gate timeout alone and
        // released_by_both would stay false.
        let gate = std::sync::Arc::new(ManifestGate::new());
        let mut fixture = Fixture::new();
        fixture.manifest_gate = Some(gate.clone());
        let layer_a = oci::single_file_tar("a", b"a\n").unwrap();
        let layer_b = oci::single_file_tar("b", b"b\n").unwrap();
        route_image(&fixture, "owner/a", &image_parts(&layer_a, "/a"));
        route_image(&fixture, "owner/b", &image_parts(&layer_b, "/b"));
        let dir = temp_dir("parallel");
        let cache = ImageCache::new(dir.join("cache"));
        let (a, b) = std::thread::scope(|scope| {
            let first = scope.spawn(|| {
                cache.ensure(
                    &fixture,
                    &reference("owner/a"),
                    PullPolicy::IfNotPresent,
                    None,
                    &BTreeSet::new(),
                )
            });
            let second = scope.spawn(|| {
                cache.ensure(
                    &fixture,
                    &reference("owner/b"),
                    PullPolicy::IfNotPresent,
                    None,
                    &BTreeSet::new(),
                )
            });
            (first.join().unwrap(), second.join().unwrap())
        });
        let (a, b) = (a.unwrap(), b.unwrap());
        assert!(
            gate.released_by_both(),
            "both fetches were inside the fetch section at the same time"
        );
        assert_ne!(a.manifest_digest, b.manifest_digest);
        assert!(a.rootfs.join("a").exists());
        assert!(b.rootfs.join("b").exists());
        assert_eq!(fixture.count("/manifests/"), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_lock_waits_for_holder_and_ignores_leftover_lock_file() {
        let dir = temp_dir("lock");
        let locks = dir.join("locks");
        std::fs::create_dir_all(&locks).unwrap();
        // A leftover lock file (holder crashed, or a previous run) must
        // not block or be "taken over" by age: only the OS lock counts.
        // The old create_new lock would wait out its 120s timeout here.
        std::fs::write(locks.join("cache.lock"), "99999\n").unwrap();
        let held = FileLock::acquire(&locks.join("cache.lock")).unwrap();

        // While held, a second acquirer blocks (no timeout, no steal).
        let (tx, rx) = std::sync::mpsc::channel();
        let waiter_dir = locks.clone();
        let waiter = std::thread::spawn(move || {
            let _lock = FileLock::acquire(&waiter_dir.join("cache.lock")).unwrap();
            tx.send(()).unwrap();
        });
        assert!(
            rx.recv_timeout(Duration::from_millis(200)).is_err(),
            "second acquire must wait for the holder"
        );
        drop(held);
        rx.recv_timeout(Duration::from_secs(5))
            .expect("waiter acquires once the holder releases");
        waiter.join().unwrap();
        // Dropping never unlinks the lock file, so no waiter can end up
        // locking a different inode than a live holder.
        assert!(locks.join("cache.lock").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn eviction_removes_only_unreferenced_images_and_keeps_shared_blobs() {
        let fixture = Fixture::new();
        let layer = oci::single_file_tar("hello", b"shared layer\n").unwrap();
        let parts_a = image_parts(&layer, "/a");
        let parts_b = image_parts(&layer, "/b");
        route_image(&fixture, "owner/a", &parts_a);
        route_image(&fixture, "owner/b", &parts_b);
        let dir = temp_dir("evict");
        let cache = ImageCache::new(dir.join("cache"));
        let a = cache
            .ensure_at(
                &fixture,
                &reference("owner/a"),
                PullPolicy::IfNotPresent,
                None,
                &BTreeSet::new(),
                100,
            )
            .unwrap();
        let b = cache
            .ensure_at(
                &fixture,
                &reference("owner/b"),
                PullPolicy::IfNotPresent,
                None,
                &BTreeSet::new(),
                200,
            )
            .unwrap();
        // Cap one byte under the current store: something must go, but
        // A is referenced (running), so B goes even though B is newer.
        let total = cache.blob_store_bytes().unwrap();
        let capped = ImageCache::new(dir.join("cache")).with_max_bytes(Some(total - 1));
        let evicted = capped
            .evict(&BTreeSet::from([a.manifest_digest.clone()]))
            .unwrap();
        assert_eq!(evicted, vec![b.manifest_digest.clone()]);
        assert!(capped.lookup(&reference("owner/a")).is_some());
        assert!(capped.lookup(&reference("owner/b")).is_none());
        assert!(!b.rootfs.exists());
        // The shared layer blob survives with A; B's config blob is gone.
        assert!(
            capped.blob_path(&parts_a[2].0).exists(),
            "shared layer kept"
        );
        assert!(
            !capped.blob_path(&parts_b[1].0).exists(),
            "B config evicted"
        );
        assert!(capped.blob_path(&parts_a[1].0).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn eviction_counts_unpacked_rootfs_toward_the_cap() {
        let fixture = Fixture::new();
        let layer = oci::single_file_tar("hello", b"unpacked bytes\n").unwrap();
        route_image(&fixture, "owner/app", &image_parts(&layer, "/hello"));
        let dir = temp_dir("evict-rootfs");
        let cache = ImageCache::new(dir.join("cache"));
        let image = cache
            .ensure(
                &fixture,
                &reference("owner/app"),
                PullPolicy::IfNotPresent,
                None,
                &BTreeSet::new(),
            )
            .unwrap();
        // The blobs alone fit the cap exactly; only the unpacked
        // rootfs tree pushes the cache over it. Counting blobs only
        // (the old shortcut) would evict nothing here.
        let blob_bytes = cache.blob_store_bytes().unwrap();
        assert!(cache.cache_bytes().unwrap() > blob_bytes);
        let capped = ImageCache::new(dir.join("cache")).with_max_bytes(Some(blob_bytes));
        // A referenced image is never evicted, even over the cap.
        let evicted = capped
            .evict(&BTreeSet::from([image.manifest_digest.clone()]))
            .unwrap();
        assert!(evicted.is_empty(), "referenced image kept over cap");
        assert!(image.rootfs.join("hello").exists());
        // Unreferenced, the rootfs bytes make it the eviction victim.
        let evicted = capped.evict(&BTreeSet::new()).unwrap();
        assert_eq!(evicted, vec![image.manifest_digest.clone()]);
        assert!(!image.rootfs.exists());
        assert!(capped.lookup(&reference("owner/app")).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rootfs_hard_links_are_not_double_counted() {
        let fixture = Fixture::new();
        let layer = oci::single_file_tar("hello", b"linked bytes\n").unwrap();
        let parts = image_parts(&layer, "/hello");
        route_image(&fixture, "owner/app", &parts);
        let dir = temp_dir("evict-hardlink");
        let cache = ImageCache::new(dir.join("cache"));
        let image = cache
            .ensure(
                &fixture,
                &reference("owner/app"),
                PullPolicy::IfNotPresent,
                None,
                &BTreeSet::new(),
            )
            .unwrap();
        let before = cache.cache_bytes().unwrap();
        // A rootfs file hard-linked into the blob store is the blob's
        // bytes, already counted; a second link to an unpacked file
        // is the same bytes again. Neither may grow the total, or a
        // naive per-path sum would evict images that fit.
        std::fs::hard_link(
            cache.blob_path(&parts[2].0),
            image.rootfs.join("layer-blob"),
        )
        .unwrap();
        std::fs::hard_link(image.rootfs.join("hello"), image.rootfs.join("hello-again")).unwrap();
        assert_eq!(cache.cache_bytes().unwrap(), before);
        // And a cap at exactly the counted total evicts nothing.
        let capped = ImageCache::new(dir.join("cache")).with_max_bytes(Some(before));
        assert!(capped.evict(&BTreeSet::new()).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn eviction_saturates_on_sparse_rootfs_lengths_that_overflow_u64() {
        let fixture = Fixture::new();
        let layer = oci::single_file_tar("hello", b"sparse bytes\n").unwrap();
        route_image(&fixture, "owner/app", &image_parts(&layer, "/hello"));
        let dir = temp_dir("evict-overflow");
        let cache = ImageCache::new(dir.join("cache"));
        let image = cache
            .ensure(
                &fixture,
                &reference("owner/app"),
                PullPolicy::IfNotPresent,
                None,
                &BTreeSet::new(),
            )
            .unwrap();
        // Image-controlled sparse lengths (the unpacker set_len()s
        // GNU sparse entries) whose sum overflows u64: a wrapping
        // sum would look under cap and disable eviction, a checked
        // sum would panic in debug builds.
        for name in ["sparse-a", "sparse-b", "sparse-c"] {
            let file = std::fs::File::create(image.rootfs.join(name)).unwrap();
            file.set_len(i64::MAX as u64).unwrap();
        }
        assert_eq!(cache.cache_bytes().unwrap(), u64::MAX);
        let capped = ImageCache::new(dir.join("cache")).with_max_bytes(Some(u64::MAX - 1));
        let evicted = capped.evict(&BTreeSet::new()).unwrap();
        assert_eq!(evicted, vec![image.manifest_digest.clone()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn eviction_tolerates_an_unreadable_rootfs_subdirectory() {
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            // Root bypasses DAC checks, so a mode-000 directory is
            // still readable and this scenario cannot be reproduced.
            return;
        }
        let fixture = Fixture::new();
        let layer = oci::single_file_tar("hello", b"locked bytes\n").unwrap();
        route_image(&fixture, "owner/app", &image_parts(&layer, "/hello"));
        let dir = temp_dir("evict-unreadable");
        let cache = ImageCache::new(dir.join("cache"));
        let image = cache
            .ensure(
                &fixture,
                &reference("owner/app"),
                PullPolicy::IfNotPresent,
                None,
                &BTreeSet::new(),
            )
            .unwrap();
        // An image shipping a mode-000 directory: accounting must
        // skip the unreadable subtree, not fail eviction.
        let locked = image.rootfs.join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::write(locked.join("secret"), b"secret\n").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let counted = cache.cache_bytes().unwrap();
        assert!(counted > cache.blob_store_bytes().unwrap());
        let capped = ImageCache::new(dir.join("cache")).with_max_bytes(Some(counted));
        assert!(capped.evict(&BTreeSet::new()).unwrap().is_empty());
        // Restore permissions so cleanup can remove the tree.
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn credentialed_token_flow_sends_basic_to_token_endpoint() {
        let fixture = Fixture::new();
        let layer = oci::single_file_tar("hello", b"hi\n").unwrap();
        let parts = image_parts(&layer, "/hello");
        fixture.route(
            "https://ghcr.io/v2/owner/app/manifests/latest",
            Response {
                status: 401,
                headers: vec![(
                    "WWW-Authenticate".to_owned(),
                    "Bearer realm=\"https://ghcr.io/token\",service=\"ghcr.io\",\
                     scope=\"repository:owner/app:pull\""
                        .to_owned(),
                )],
                body: vec![],
            },
        );
        fixture.route(
            "https://ghcr.io/token?service=ghcr.io&scope=repository%3Aowner%2Fapp%3Apull",
            ok(br#"{"token":"sekrit-token"}"#.to_vec()),
        );
        fixture.route(
            "https://ghcr.io/v2/owner/app/manifests/latest",
            ok(parts[0].1.clone()),
        );
        fixture.route(
            &format!("https://ghcr.io/v2/owner/app/blobs/{}", parts[1].0),
            ok(parts[1].1.clone()),
        );
        fixture.route(
            &format!("https://ghcr.io/v2/owner/app/blobs/{}", parts[2].0),
            ok(parts[2].1.clone()),
        );
        // Docker config with base64 auth, as `docker login` writes it.
        let config = DockerConfig::from_json(
            format!(
                r#"{{"auths":{{"ghcr.io":{{"auth":"{}"}}}}}}"#,
                base64_encode(b"alice:wonderland")
            )
            .as_bytes(),
        )
        .unwrap();
        let credentials = config.credentials_for("ghcr.io").unwrap();
        let dir = temp_dir("credentials");
        let cache = ImageCache::new(dir.join("cache"));
        cache
            .ensure(
                &fixture,
                &reference("owner/app"),
                PullPolicy::IfNotPresent,
                Some(credentials),
                &BTreeSet::new(),
            )
            .unwrap();
        assert_eq!(
            fixture.header_sent("/token", "Authorization").as_deref(),
            Some(format!("Basic {}", base64_encode(b"alice:wonderland")).as_str())
        );
        assert_eq!(
            fixture
                .header_sent("/manifests/", "Authorization")
                .as_deref(),
            Some("Bearer sekrit-token")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn credentials_are_refused_over_plaintext_token_realm() {
        let fixture = Fixture::new();
        fixture.route(
            "https://ghcr.io/v2/owner/app/manifests/latest",
            Response {
                status: 401,
                headers: vec![(
                    "WWW-Authenticate".to_owned(),
                    "Bearer realm=\"http://evil.example/token\",service=\"ghcr.io\"".to_owned(),
                )],
                body: vec![],
            },
        );
        let credentials =
            RegistryCredentials::new("alice".to_owned(), "wonderland".to_owned()).unwrap();
        let dir = temp_dir("plaintext");
        let cache = ImageCache::new(dir.join("cache"));
        let err = cache
            .ensure(
                &fixture,
                &reference("owner/app"),
                PullPolicy::IfNotPresent,
                Some(&credentials),
                &BTreeSet::new(),
            )
            .unwrap_err();
        assert!(matches!(err, PullError::Auth(_)), "{err}");
        assert_eq!(fixture.count("evil.example"), 0, "password never sent");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_cached_blob_is_refetched_on_always() {
        let fixture = Fixture::new();
        let layer = oci::single_file_tar("hello", b"hi\n").unwrap();
        let parts = image_parts(&layer, "/hello");
        route_image(&fixture, "owner/app", &parts);
        let dir = temp_dir("corrupt");
        let cache = ImageCache::new(dir.join("cache"));
        let reference = reference("owner/app");
        cache
            .ensure(
                &fixture,
                &reference,
                PullPolicy::IfNotPresent,
                None,
                &BTreeSet::new(),
            )
            .unwrap();
        std::fs::write(cache.blob_path(&parts[2].0), b"corrupted").unwrap();
        // Manifest + layer routes for the healing pull; config is cached.
        fixture.route(
            "https://ghcr.io/v2/owner/app/manifests/latest",
            ok(parts[0].1.clone()),
        );
        fixture.route(
            &format!("https://ghcr.io/v2/owner/app/blobs/{}", parts[2].0),
            ok(parts[2].1.clone()),
        );
        cache
            .ensure(
                &fixture,
                &reference,
                PullPolicy::Always,
                None,
                &BTreeSet::new(),
            )
            .unwrap();
        assert_eq!(
            std::fs::read(cache.blob_path(&parts[2].0)).unwrap(),
            parts[2].1,
            "corrupt blob healed from the registry"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn docker_config_parsing_and_registry_aliases() {
        let config = DockerConfig::from_json(
            format!(
                r#"{{"auths":{{
                    "https://index.docker.io/v1/":{{"auth":"{}"}},
                    "ghcr.io":{{"username":"bob","password":"p:a:ss"}},
                    "quay.io":{{"identitytoken":"ignored"}}
                }}}}"#,
                base64_encode(b"alice:wonderland")
            )
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(
            config.credentials_for("docker.io").unwrap().username,
            "alice"
        );
        assert_eq!(
            config.credentials_for("ghcr.io").unwrap().password,
            "p:a:ss"
        );
        assert!(config.credentials_for("quay.io").is_none());
        assert!(config.credentials_for("registry.example").is_none());
        // Malformed auth is an error naming the registry, not a silent skip.
        let err = DockerConfig::from_json(br#"{"auths":{"ghcr.io":{"auth":"!!!"}}}"#).unwrap_err();
        assert!(err.to_string().contains("ghcr.io"), "{err}");
        // Debug never prints the password.
        let credentials = config.credentials_for("docker.io").unwrap();
        assert!(!format!("{credentials:?}").contains("wonderland"));
    }

    #[test]
    fn pull_policy_parsing() {
        assert_eq!(PullPolicy::parse("always").unwrap(), PullPolicy::Always);
        assert_eq!(
            PullPolicy::parse("If-Not-Present").unwrap(),
            PullPolicy::IfNotPresent
        );
        assert_eq!(PullPolicy::parse("never").unwrap(), PullPolicy::Never);
        assert!(PullPolicy::parse("sometimes").is_err());
        assert_eq!(PullPolicy::default(), PullPolicy::IfNotPresent);
    }

    #[test]
    fn base64_round_trips_and_rejects_garbage() {
        for data in [&b""[..], b"f", b"fo", b"foo", b"alice:wonderland"] {
            assert_eq!(base64_decode(&base64_encode(data)).unwrap(), data);
        }
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_decode("Zm9v").unwrap(), b"foo");
        assert!(base64_decode("Zm9!").is_none());
        assert!(base64_decode("Z").is_none());
    }
}
