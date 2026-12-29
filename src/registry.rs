//! Image reference parsing and anonymous registry pull (fleetr-runtime#22).
//!
//! [`ImageReference::parse`] implements the usual `name[:tag][@digest]`
//! grammar (default registry `docker.io`, default tag `latest`, `library/`
//! prefix for official images). [`pull`] speaks the OCI distribution pull
//! flow — manifest/index fetch, multi-arch index selection for the host
//! platform, `WWW-Authenticate` bearer-token challenge for anonymous pull,
//! redirect following for blobs — and stores the result as a local OCI
//! layout that [`crate::oci::unpack_layout`] can unpack. Every blob is
//! digest-verified before it is stored; a mismatch stores nothing.
//!
//! The pull logic runs over a [`Transport`] so tests use recorded fixture
//! responses instead of a public registry. [`HttpTransport`] is the real
//! transport: a small HTTP/1.1 client over `TcpStream`, with rustls and the
//! webpki root store for `https` (plain `http` only for loopback
//! registries, the Docker convention for local registries).
//!
//! Private-registry credentials and the content-addressed cache / pull
//! policy live in [`crate::cache`] (fleetr-runtime#23); this module takes
//! optional credentials for the token challenge and can reuse blobs the
//! cache already holds.
//! Blobs stream to a temporary file while their digest is computed
//! incrementally, so a large layer never has to fit in memory; only
//! verified blobs are renamed into the layout (fleetr-runtime#53).

use crate::cache::RegistryCredentials;
use crate::oci;
use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

const DOCKER_MANIFEST_MEDIA_TYPE: &str = "application/vnd.docker.distribution.manifest.v2+json";
const DOCKER_MANIFEST_LIST_MEDIA_TYPE: &str =
    "application/vnd.docker.distribution.manifest.list.v2+json";
const ACCEPT_MANIFEST: &str = "application/vnd.oci.image.index.v1+json, \
    application/vnd.oci.image.manifest.v1+json, \
    application/vnd.docker.distribution.manifest.list.v2+json, \
    application/vnd.docker.distribution.manifest.v2+json";
const MAX_REDIRECTS: usize = 5;
const MAX_INDEX_DEPTH: usize = 4;

/// Why a pull (or reference parse) failed. Not-found, auth and network
/// failures are distinct so callers can report/retry them differently.
#[derive(Debug)]
pub enum PullError {
    /// The reference string is malformed; the message names the problem.
    InvalidReference(String),
    /// The registry answered 404 for the manifest or a blob.
    NotFound(String),
    /// Pull was refused (401/403): no credentials, wrong credentials, or
    /// a challenge this client cannot answer.
    Auth(String),
    /// Pull policy `never` and the image is not in the local cache
    /// (fleetr-runtime#23).
    NotInCache(String),
    /// Transport failure, DNS/connect/TLS error, or a 5xx from the registry.
    Network(String),
    /// The registry answered something that is not a valid OCI response.
    InvalidResponse(String),
    /// Downloaded bytes do not hash to the digest that named them.
    DigestMismatch { expected: String, actual: String },
    /// Writing the local layout failed.
    Io(io::Error),
}

impl fmt::Display for PullError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PullError::InvalidReference(m) => write!(f, "invalid image reference: {m}"),
            PullError::NotFound(m) => write!(f, "not found: {m}"),
            PullError::Auth(m) => write!(f, "registry auth failed: {m}"),
            PullError::NotInCache(m) => write!(f, "image not in cache: {m}"),
            PullError::Network(m) => write!(f, "registry network error: {m}"),
            PullError::InvalidResponse(m) => write!(f, "invalid registry response: {m}"),
            PullError::DigestMismatch { expected, actual } => {
                write!(
                    f,
                    "digest mismatch: expected {expected}, content hashes to {actual}"
                )
            }
            PullError::Io(e) => write!(f, "writing image layout: {e}"),
        }
    }
}

impl std::error::Error for PullError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            PullError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for PullError {
    fn from(e: io::Error) -> Self {
        PullError::Io(e)
    }
}

fn invalid_ref(msg: impl Into<String>) -> PullError {
    PullError::InvalidReference(msg.into())
}

/// A parsed image reference: `registry/repository[:tag][@digest]`, with
/// defaults applied (`docker.io`, `library/` prefix, tag `latest` when
/// neither tag nor digest is given).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageReference {
    pub registry: String,
    pub repository: String,
    pub tag: Option<String>,
    pub digest: Option<String>,
}

impl ImageReference {
    pub fn parse(input: &str) -> Result<Self, PullError> {
        let input = input.trim();
        if input.is_empty() {
            return Err(invalid_ref("reference is empty"));
        }
        if input.chars().any(char::is_whitespace) {
            return Err(invalid_ref(format!("{input:?} contains whitespace")));
        }
        // Digest pinning: name@sha256:<64 lowercase hex>.
        let (name, digest) = match input.split_once('@') {
            Some((name, digest)) => {
                if name.is_empty() {
                    return Err(invalid_ref(format!("{input:?} has no name before '@'")));
                }
                validate_digest(digest)?;
                (name, Some(digest.to_owned()))
            }
            None => (input, None),
        };
        // Tag: a ':' in the last path component (a ':' earlier is a
        // registry port).
        let last_slash = name.rfind('/');
        let (name, tag) = match name.rfind(':') {
            Some(colon) if last_slash.is_none_or(|s| colon > s) => {
                let tag = &name[colon + 1..];
                validate_tag(tag)?;
                (&name[..colon], Some(tag.to_owned()))
            }
            _ => (name, None),
        };
        if name.is_empty() || name.ends_with('/') {
            return Err(invalid_ref(format!(
                "{input:?} has an empty repository name"
            )));
        }
        // The first component is a registry host iff it contains '.' or
        // ':' or is exactly "localhost" (the Docker rule).
        let (registry, repository) = match name.split_once('/') {
            Some((first, rest))
                if first.contains('.') || first.contains(':') || first == "localhost" =>
            {
                (first.to_owned(), rest.to_owned())
            }
            _ => ("docker.io".to_owned(), name.to_owned()),
        };
        let registry = normalize_registry(&registry)?;
        let repository = if registry == "docker.io" && !repository.contains('/') {
            format!("library/{repository}")
        } else {
            repository
        };
        validate_repository(&repository)?;
        let tag = match (tag, &digest) {
            (Some(t), _) => Some(t),
            (None, None) => Some("latest".to_owned()),
            (None, Some(_)) => None,
        };
        Ok(ImageReference {
            registry,
            repository,
            tag,
            digest,
        })
    }

    /// What to put in `/v2/<repository>/manifests/<reference>`: the digest
    /// when pinned, else the tag.
    pub fn manifest_reference(&self) -> &str {
        self.digest
            .as_deref()
            .or(self.tag.as_deref())
            .expect("parse always sets a tag or a digest")
    }

    /// Base URL of the registry API. Loopback registries are plain HTTP
    /// (local development registries rarely have certificates); everything
    /// else is HTTPS. Docker Hub's canonical name `docker.io` is not its
    /// API host: `https://docker.io/v2/...` redirects to the www.docker.com
    /// homepage, so API requests must address `registry-1.docker.io`
    /// (fleetr-runtime#49). `registry` stays `docker.io` for display and
    /// credentials lookup.
    fn base_url(&self) -> String {
        if self.registry == "docker.io" {
            return "https://registry-1.docker.io".to_owned();
        }
        let host = self
            .registry
            .rsplit_once(':')
            .map_or(&self.registry[..], |(h, _)| {
                // Only strip a port; an IPv6 literal keeps its colons inside [].
                if h.ends_with(']') || !h.contains(':') {
                    h
                } else {
                    &self.registry[..]
                }
            });
        let loopback = matches!(host, "localhost" | "127.0.0.1" | "[::1]");
        let scheme = if loopback { "http" } else { "https" };
        format!("{scheme}://{}", self.registry)
    }
}

impl fmt::Display for ImageReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.registry, self.repository)?;
        if let Some(tag) = &self.tag {
            write!(f, ":{tag}")?;
        }
        if let Some(digest) = &self.digest {
            write!(f, "@{digest}")?;
        }
        Ok(())
    }
}

fn validate_digest(digest: &str) -> Result<(), PullError> {
    let hex = digest.strip_prefix("sha256:").ok_or_else(|| {
        invalid_ref(format!(
            "digest {digest:?} is not sha256:<hex> (only sha256 digests are supported)"
        ))
    })?;
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(invalid_ref(format!(
            "digest {digest:?} must be sha256: followed by 64 lowercase hex characters"
        )));
    }
    Ok(())
}

fn validate_tag(tag: &str) -> Result<(), PullError> {
    let ok = !tag.is_empty()
        && tag.len() <= 128
        && tag
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(invalid_ref(format!(
            "tag {tag:?} must match [A-Za-z0-9_][A-Za-z0-9_.-]{{0,127}}"
        )))
    }
}

fn normalize_registry(registry: &str) -> Result<String, PullError> {
    // Docker Hub's historical hostnames all mean the canonical docker.io;
    // base_url() maps that name to the real API host registry-1.docker.io,
    // because docker.io itself redirects /v2/ to the www.docker.com
    // homepage instead of answering the registry API.
    let registry = match registry {
        "index.docker.io" | "registry-1.docker.io" => "docker.io",
        other => other,
    };
    let (host, port) = match registry.rsplit_once(':') {
        Some((host, port)) if !host.ends_with(']') || registry.contains("]:") => (host, Some(port)),
        _ => (registry, None),
    };
    if host.is_empty() {
        return Err(invalid_ref(format!("registry {registry:?} has no host")));
    }
    if host != host.to_ascii_lowercase() {
        return Err(invalid_ref(format!(
            "registry host {host:?} must be lowercase"
        )));
    }
    let host_ok = if host.starts_with('[') && host.ends_with(']') {
        host[1..host.len() - 1]
            .parse::<std::net::Ipv6Addr>()
            .is_ok()
    } else {
        host.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
            && !host.starts_with(['.', '-'])
            && !host.ends_with(['.', '-'])
            && !host.contains("..")
    };
    if !host_ok {
        return Err(invalid_ref(format!("registry host {host:?} is malformed")));
    }
    if let Some(port) = port {
        match port.parse::<u16>() {
            Ok(0) | Err(_) => {
                return Err(invalid_ref(format!(
                    "registry port {port:?} is not a valid port number"
                )))
            }
            Ok(_) => {}
        }
    }
    Ok(registry.to_owned())
}

fn validate_repository(repository: &str) -> Result<(), PullError> {
    if repository.len() > 255 {
        return Err(invalid_ref(format!(
            "repository {repository:?} is longer than 255 characters"
        )));
    }
    for component in repository.split('/') {
        // [a-z0-9]+ with '.', '_', '__' or '-' separators between groups.
        let ok = !component.is_empty()
            && component.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
            })
            && component
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && component
                .bytes()
                .last()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && !component.contains("..")
            && !component.contains("___")
            && !component.contains(".-")
            && !component.contains("-.")
            && !component.contains("._")
            && !component.contains("_.");
        if !ok {
            return Err(invalid_ref(format!(
                "repository component {component:?} must be lowercase alphanumerics \
                 separated by '.', '_', '__' or '-'"
            )));
        }
    }
    Ok(())
}

/// One HTTP response as the pull logic sees it. Redirects are *not*
/// followed by the transport; [`pull`] follows them so it can drop the
/// Authorization header when a blob redirect leaves the registry origin
/// (registries redirect blobs to signed storage URLs, and an https ->
/// http downgrade must not carry the token in plaintext).
#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// One HTTP response whose body is read incrementally. Blob downloads
/// use this so a large layer streams to disk instead of being held in
/// memory whole.
pub struct StreamingResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Box<dyn Read + Send>,
}

impl StreamingResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// The HTTP GET the pull flow needs. Implementations must not follow
/// redirects and must report transport failures as [`PullError::Network`].
pub trait Transport {
    fn get(&self, url: &str, headers: &[(String, String)]) -> Result<Response, PullError>;

    /// Like [`Transport::get`], but the body is a reader consumed chunk
    /// by chunk. The default wraps `get`, which holds the body in
    /// memory; transports that can stream (the real HTTP one) override
    /// it so blob downloads never materialize the whole blob.
    fn get_streaming(
        &self,
        url: &str,
        headers: &[(String, String)],
    ) -> Result<StreamingResponse, PullError> {
        let response = self.get(url, headers)?;
        Ok(StreamingResponse {
            status: response.status,
            headers: response.headers,
            body: Box::new(io::Cursor::new(response.body)),
        })
    }
}

/// Result of a successful [`pull`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PulledImage {
    /// Digest of the (platform-selected) image manifest.
    pub manifest_digest: String,
    /// The layout directory that was written.
    pub layout_dir: PathBuf,
    /// Every blob digest in the layout, manifest first, then config and
    /// layers in manifest order (the cache keys its store by these).
    pub blobs: Vec<String>,
}

/// OCI architecture name of the host.
fn host_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

/// Pulls `reference` into an OCI layout at `layout_dir` (created if
/// missing), selecting the host platform from a multi-arch index.
pub fn pull(
    transport: &dyn Transport,
    reference: &ImageReference,
    layout_dir: &Path,
) -> Result<PulledImage, PullError> {
    pull_for_platform(transport, reference, layout_dir, "linux", host_arch())
}

/// [`pull`] with an explicit platform (tests, cross-architecture fetch).
pub fn pull_for_platform(
    transport: &dyn Transport,
    reference: &ImageReference,
    layout_dir: &Path,
    os: &str,
    arch: &str,
) -> Result<PulledImage, PullError> {
    pull_impl(transport, reference, layout_dir, os, arch, None, None)
}

/// [`pull`] with private-registry credentials for the token challenge.
pub fn pull_with_credentials(
    transport: &dyn Transport,
    reference: &ImageReference,
    layout_dir: &Path,
    credentials: Option<&RegistryCredentials>,
) -> Result<PulledImage, PullError> {
    pull_impl(
        transport,
        reference,
        layout_dir,
        "linux",
        host_arch(),
        credentials,
        None,
    )
}

/// The pull core. `cached_blob` supplies blobs the content-addressed
/// cache already holds (by digest): a hit is digest-verified exactly
/// like a download and never touches the network, so re-pulling an
/// image whose layers are cached fetches only the manifest.
/// Supplies a cached blob's bytes by digest, when the cache holds it.
pub(crate) type CachedBlobSource<'a> = &'a dyn Fn(&str) -> Option<Box<dyn Read>>;

#[allow(clippy::too_many_arguments)]
pub(crate) fn pull_impl(
    transport: &dyn Transport,
    reference: &ImageReference,
    layout_dir: &Path,
    os: &str,
    arch: &str,
    credentials: Option<&RegistryCredentials>,
    cached_blob: Option<CachedBlobSource<'_>>,
) -> Result<PulledImage, PullError> {
    let mut client = Client {
        transport,
        reference,
        token: None,
        credentials,
        basic_sent: false,
    };
    // A digest pin is verified inside fetch_manifest against the bytes
    // that digest addressed: the pin may name a multi-arch index, whose
    // digest differs from the platform manifest selected inside it, so
    // comparing the pin to the final manifest digest would reject every
    // index-pinned pull.
    let (manifest_bytes, manifest_digest) =
        client.fetch_manifest(reference.manifest_reference(), os, arch, 0)?;
    let manifest: serde_json::Value = serde_json::from_slice(&manifest_bytes).map_err(|e| {
        PullError::InvalidResponse(format!("manifest {manifest_digest} is not valid JSON: {e}"))
    })?;
    let mut blob_digests: Vec<String> = vec![manifest_digest.clone()];
    let mut descriptors = Vec::new();
    if let Some(config) = manifest.get("config") {
        descriptors.push(("config", config.clone()));
    }
    match manifest["layers"].as_array() {
        Some(layers) => {
            for layer in layers {
                descriptors.push(("layer", layer.clone()));
            }
        }
        None => {
            return Err(PullError::InvalidResponse(format!(
                "manifest {manifest_digest} has no layers array"
            )))
        }
    }
    // Stage every blob in a temp directory inside the layout and only
    // rename them into `blobs/sha256` once all are verified: a digest
    // or size mismatch, a network error, or an interruption mid-pull
    // leaves no cache entry and no temp file behind (the staging
    // directory is removed on drop, success or failure).
    std::fs::create_dir_all(layout_dir)?;
    let staging = StagingDir::create(layout_dir)?;
    std::fs::write(
        staging.path().join(&manifest_digest["sha256:".len()..]),
        &manifest_bytes,
    )?;
    for (what, descriptor) in &descriptors {
        let digest = descriptor["digest"].as_str().ok_or_else(|| {
            PullError::InvalidResponse(format!("{what} descriptor has no digest"))
        })?;
        validate_digest(digest).map_err(|_| {
            PullError::InvalidResponse(format!("{what} digest {digest:?} is not sha256:<hex>"))
        })?;
        if blob_digests.iter().any(|d| d == digest) {
            continue; // same blob referenced twice (e.g. empty layers)
        }
        let reader: Box<dyn Read> = match cached_blob.and_then(|get| get(digest)) {
            Some(reader) => reader,
            None => client.fetch_blob(digest)?,
        };
        store_blob_stream(
            reader,
            digest,
            descriptor["size"].as_u64(),
            what,
            staging.path(),
        )?;
        blob_digests.push(digest.to_owned());
    }
    write_layout(
        layout_dir,
        reference,
        &manifest_digest,
        manifest_bytes.len(),
        &blob_digests,
        staging.path(),
        os,
        arch,
    )?;
    Ok(PulledImage {
        manifest_digest,
        layout_dir: layout_dir.to_path_buf(),
        blobs: blob_digests,
    })
}

/// A staging directory inside the layout dir, removed on drop so a
/// failed or interrupted pull leaves no temp files behind.
struct StagingDir {
    path: PathBuf,
}

impl StagingDir {
    fn create(layout_dir: &Path) -> Result<Self, PullError> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let path = layout_dir.join(format!(
            ".tmp-blobs-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path)?;
        Ok(StagingDir { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Streams one blob from `reader` to a temp file in `dir`, computing
/// its digest incrementally, and renames it to its digest name only
/// after size and digest verify against the descriptor. The
/// descriptor size is a hard cap enforced while streaming: once more
/// bytes arrive than the descriptor declares, the download is aborted
/// (before writing the excess) so a hostile or broken registry cannot
/// fill the disk. Any failure removes the temp file.
fn store_blob_stream(
    mut reader: impl Read,
    digest: &str,
    size: Option<u64>,
    what: &str,
    dir: &Path,
) -> Result<(), PullError> {
    use sha2::{Digest as _, Sha256};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let hex = &digest["sha256:".len()..];
    let tmp = dir.join(format!(
        ".tmp-{hex}-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| {
        let mut file = std::fs::File::create(&tmp)?;
        let mut hasher = Sha256::new();
        let mut received: u64 = 0;
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut buf).map_err(|e| {
                PullError::Network(format!("downloading {what} blob {digest}: {e}"))
            })?;
            if n == 0 {
                break;
            }
            received += n as u64;
            if let Some(size) = size {
                if received > size {
                    return Err(PullError::InvalidResponse(format!(
                        "{what} blob {digest}: descriptor size {size}, \
                         downloaded {received} bytes"
                    )));
                }
            }
            hasher.update(&buf[..n]);
            file.write_all(&buf[..n])?;
        }
        if let Some(size) = size {
            if received != size {
                return Err(PullError::InvalidResponse(format!(
                    "{what} blob {digest}: descriptor size {size}, \
                     downloaded {received} bytes"
                )));
            }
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
            return Err(PullError::DigestMismatch {
                expected: digest.to_owned(),
                actual,
            });
        }
        drop(file);
        std::fs::rename(&tmp, dir.join(hex))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Stores verified blobs plus `oci-layout` and an `index.json` pointing at
/// the pulled manifest. Blobs were staged under their digest names in
/// `staging_dir` (same filesystem) and land via rename, so a crash never
/// leaves a partial blob under its digest name in the layout.
#[allow(clippy::too_many_arguments)]
fn write_layout(
    layout_dir: &Path,
    reference: &ImageReference,
    manifest_digest: &str,
    manifest_size: usize,
    blobs: &[String],
    staging_dir: &Path,
    os: &str,
    arch: &str,
) -> Result<(), PullError> {
    let blob_dir = layout_dir.join("blobs/sha256");
    std::fs::create_dir_all(&blob_dir)?;
    for digest in blobs {
        let hex = &digest["sha256:".len()..];
        std::fs::rename(staging_dir.join(hex), blob_dir.join(hex))?;
    }
    let mut descriptor = serde_json::json!({
        "mediaType": oci::MANIFEST_MEDIA_TYPE,
        "digest": manifest_digest,
        "size": manifest_size,
        "platform": { "architecture": arch, "os": os },
    });
    if let Some(tag) = &reference.tag {
        descriptor["annotations"] = serde_json::json!({
            "org.opencontainers.image.ref.name": tag,
        });
    }
    let index = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": oci::INDEX_MEDIA_TYPE,
        "manifests": [descriptor],
    });
    std::fs::write(
        layout_dir.join("oci-layout"),
        br#"{"imageLayoutVersion":"1.0.0"}"#,
    )?;
    std::fs::write(layout_dir.join("index.json"), serde_json::to_vec(&index)?)?;
    Ok(())
}

impl From<serde_json::Error> for PullError {
    fn from(e: serde_json::Error) -> Self {
        PullError::Io(io::Error::from(e))
    }
}

struct Client<'a> {
    transport: &'a dyn Transport,
    reference: &'a ImageReference,
    token: Option<String>,
    credentials: Option<&'a RegistryCredentials>,
    /// A direct `Basic` challenge was already answered; a second 401 is
    /// wrong credentials, not another retry.
    basic_sent: bool,
}

impl Client<'_> {
    /// GET with redirect following and one anonymous-token retry on a 401
    /// Bearer challenge, reading the whole body. `what` names the
    /// resource for error messages.
    fn get(&mut self, url: &str, accept: Option<&str>, what: &str) -> Result<Response, PullError> {
        let mut response = self.get_streaming(url, accept, what)?;
        let mut body = Vec::new();
        response
            .body
            .read_to_end(&mut body)
            .map_err(|e| PullError::Network(format!("reading {what} body: {e}")))?;
        Ok(Response {
            status: response.status,
            headers: response.headers,
            body,
        })
    }

    /// [`Client::get`] without reading the body: the caller streams it
    /// (blob downloads). Redirect and auth handling are identical; a
    /// non-2xx body is dropped unread.
    fn get_streaming(
        &mut self,
        url: &str,
        accept: Option<&str>,
        what: &str,
    ) -> Result<StreamingResponse, PullError> {
        let mut url = url.to_owned();
        let mut send_token = true;
        for _ in 0..=MAX_REDIRECTS {
            let mut headers = Vec::new();
            if let Some(accept) = accept {
                headers.push(("Accept".to_owned(), accept.to_owned()));
            }
            if send_token {
                if let Some(token) = &self.token {
                    headers.push(("Authorization".to_owned(), format!("Bearer {token}")));
                } else if self.basic_sent {
                    if let Some(credentials) = self.credentials {
                        headers.push((
                            "Authorization".to_owned(),
                            credentials.basic_authorization(),
                        ));
                    }
                }
            }
            let response = self.transport.get_streaming(&url, &headers)?;
            match response.status {
                200..=299 => return Ok(response),
                301 | 302 | 303 | 307 | 308 => {
                    let location = response.header("Location").ok_or_else(|| {
                        PullError::InvalidResponse(format!(
                            "{what}: redirect {} without a Location header",
                            response.status
                        ))
                    })?;
                    let next = resolve_redirect(&url, location)?;
                    // Never leak the registry token to a storage backend,
                    // and never downgrade it to plaintext: keep sending
                    // it only while the redirect stays on the same
                    // origin (scheme and host). A same-host https -> http
                    // redirect drops it just like a cross-host one.
                    if url_origin(&next) != url_origin(&url) {
                        send_token = false;
                    }
                    url = next;
                }
                401 if self.token.is_none()
                    && response
                        .header("WWW-Authenticate")
                        .is_some_and(|c| c.trim_start().starts_with("Bearer")) =>
                {
                    let challenge = response.header("WWW-Authenticate").unwrap_or("");
                    self.token = Some(self.fetch_token(challenge, what)?);
                    // Retry the same URL with the token; loop continues.
                }
                401 if !self.basic_sent && self.credentials.is_some() => {
                    // A registry that wants HTTP Basic directly (no token
                    // endpoint). Only over https or loopback http: the
                    // password must never cross the network in plaintext.
                    if !url_allows_credentials(&url) {
                        return Err(PullError::Auth(format!(
                            "{what}: refusing to send registry credentials \
                             over plaintext {url}"
                        )));
                    }
                    self.basic_sent = true;
                    // Retry the same URL with Basic credentials.
                }
                401 | 403 => {
                    let hint = if self.credentials.is_some() {
                        "with the configured credentials"
                    } else {
                        "for anonymous pull (no credentials configured)"
                    };
                    return Err(PullError::Auth(format!(
                        "{what}: registry answered {} {hint}",
                        response.status
                    )));
                }
                404 => {
                    return Err(PullError::NotFound(format!(
                        "{what} ({} {})",
                        self.reference, url
                    )))
                }
                500..=599 => {
                    return Err(PullError::Network(format!(
                        "{what}: registry answered {}",
                        response.status
                    )))
                }
                status => {
                    return Err(PullError::InvalidResponse(format!(
                        "{what}: registry answered unexpected status {status}"
                    )))
                }
            }
        }
        Err(PullError::InvalidResponse(format!(
            "{what}: more than {MAX_REDIRECTS} redirects"
        )))
    }

    /// Answers a `WWW-Authenticate: Bearer realm=...,service=...,scope=...`
    /// challenge with a token request, carrying HTTP Basic credentials
    /// when configured (private registries issue tokens only then).
    fn fetch_token(&mut self, challenge: &str, what: &str) -> Result<String, PullError> {
        let params = parse_bearer_challenge(challenge).ok_or_else(|| {
            PullError::Auth(format!(
                "{what}: registry requires authentication this client cannot do \
                 anonymously (challenge: {challenge:?})"
            ))
        })?;
        let realm = params
            .get("realm")
            .ok_or_else(|| PullError::Auth(format!("{what}: Bearer challenge has no realm")))?;
        let scope = params
            .get("scope")
            .cloned()
            .unwrap_or_else(|| format!("repository:{}:pull", self.reference.repository));
        let mut url = realm.clone();
        let sep = if url.contains('?') { '&' } else { '?' };
        url.push(sep);
        if let Some(service) = params.get("service") {
            url.push_str(&format!("service={}&", percent_encode(service)));
        }
        url.push_str(&format!("scope={}", percent_encode(&scope)));
        let mut headers = Vec::new();
        if let Some(credentials) = self.credentials {
            if !url_allows_credentials(&url) {
                return Err(PullError::Auth(format!(
                    "{what}: refusing to send registry credentials to \
                     plaintext token endpoint {url}"
                )));
            }
            headers.push((
                "Authorization".to_owned(),
                credentials.basic_authorization(),
            ));
        }
        let response = self.transport.get(&url, &headers)?;
        match response.status {
            200..=299 => {}
            401 | 403 => {
                let hint = if self.credentials.is_some() {
                    "the configured credentials"
                } else {
                    "anonymous token"
                };
                return Err(PullError::Auth(format!(
                    "{what}: token endpoint refused {hint} (status {})",
                    response.status
                )));
            }
            404 => return Err(PullError::NotFound(format!("{what}: token endpoint"))),
            status => {
                return Err(PullError::Network(format!(
                    "{what}: token endpoint answered {status}"
                )))
            }
        }
        let body: serde_json::Value = serde_json::from_slice(&response.body).map_err(|e| {
            PullError::InvalidResponse(format!("token response is not valid JSON: {e}"))
        })?;
        let token = body["token"]
            .as_str()
            .or_else(|| body["access_token"].as_str())
            .map(str::to_owned)
            .ok_or_else(|| {
                PullError::InvalidResponse(
                    "token response has neither \"token\" nor \"access_token\"".to_owned(),
                )
            })?;
        // The token is interpolated into an Authorization header; a token
        // carrying whitespace or control characters (CR/LF above all)
        // would split the request, so refuse it at the source.
        if token.is_empty() || token.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(PullError::InvalidResponse(
                "token endpoint returned a token with whitespace or control characters".to_owned(),
            ));
        }
        Ok(token)
    }

    /// Fetches a manifest by tag or digest, resolving a multi-arch index
    /// to the `os`/`arch` manifest. Returns the manifest bytes and their
    /// digest; a digest-addressed fetch is verified against the digest.
    fn fetch_manifest(
        &mut self,
        reference: &str,
        os: &str,
        arch: &str,
        depth: usize,
    ) -> Result<(Vec<u8>, String), PullError> {
        if depth > MAX_INDEX_DEPTH {
            return Err(PullError::InvalidResponse(format!(
                "image index nested deeper than {MAX_INDEX_DEPTH} levels"
            )));
        }
        let url = format!(
            "{}/v2/{}/manifests/{}",
            self.reference.base_url(),
            self.reference.repository,
            reference
        );
        let response = self.get(&url, Some(ACCEPT_MANIFEST), "manifest")?;
        let body = response.body;
        // When addressed by digest, the bytes must be that digest, whether
        // they turn out to be a manifest or a multi-arch index: verify
        // before platform selection trusts the index contents. (The
        // Docker-Content-Digest header is advisory; the hash is the proof.)
        if reference.starts_with("sha256:") {
            let actual = oci::digest(&body);
            if actual != reference {
                return Err(PullError::DigestMismatch {
                    expected: reference.to_owned(),
                    actual,
                });
            }
        }
        let parsed: serde_json::Value = serde_json::from_slice(&body).map_err(|e| {
            PullError::InvalidResponse(format!("manifest response is not valid JSON: {e}"))
        })?;
        let is_index = parsed.get("manifests").is_some()
            || matches!(
                parsed["mediaType"].as_str(),
                Some(oci::INDEX_MEDIA_TYPE) | Some(DOCKER_MANIFEST_LIST_MEDIA_TYPE)
            );
        if is_index {
            let descriptor = select_platform(&parsed, os, arch)?;
            let digest = descriptor["digest"].as_str().ok_or_else(|| {
                PullError::InvalidResponse("index descriptor has no digest".to_owned())
            })?;
            // The descriptor digest is server-controlled. Only a real
            // sha256 digest binds the recursive fetch to these index
            // bytes; a tag-like value ("latest") would fetch whatever
            // that tag currently names and silently break a pinned
            // index. Reject anything else before recursing, as config
            // and layer descriptors already are.
            validate_digest(digest).map_err(|_| {
                PullError::InvalidResponse(format!(
                    "index descriptor digest {digest:?} is not sha256:<hex>"
                ))
            })?;
            return self.fetch_manifest(digest, os, arch, depth + 1);
        }
        let is_manifest = parsed.get("layers").is_some()
            || matches!(
                parsed["mediaType"].as_str(),
                Some(oci::MANIFEST_MEDIA_TYPE) | Some(DOCKER_MANIFEST_MEDIA_TYPE)
            );
        if !is_manifest {
            return Err(PullError::InvalidResponse(format!(
                "manifest response mediaType {:?} is neither a manifest nor an index",
                parsed["mediaType"].as_str().unwrap_or("<missing>")
            )));
        }
        let actual = oci::digest(&body);
        Ok((body, actual))
    }

    /// Opens a blob download; the caller streams the body to disk
    /// while verifying it, so the blob is never held in memory whole.
    fn fetch_blob(&mut self, digest: &str) -> Result<Box<dyn Read>, PullError> {
        let url = format!(
            "{}/v2/{}/blobs/{}",
            self.reference.base_url(),
            self.reference.repository,
            digest
        );
        Ok(self
            .get_streaming(&url, None, &format!("blob {digest}"))?
            .body)
    }
}

/// Picks the manifest descriptor for `os`/`arch` from an index, skipping
/// attestation manifests (platform `unknown/unknown`).
fn select_platform(
    index: &serde_json::Value,
    os: &str,
    arch: &str,
) -> Result<serde_json::Value, PullError> {
    let manifests = index["manifests"].as_array().ok_or_else(|| {
        PullError::InvalidResponse("image index has no manifests array".to_owned())
    })?;
    let mut available = Vec::new();
    for m in manifests {
        let platform = m.get("platform");
        let (m_os, m_arch) = match platform {
            Some(p) => (
                p["os"].as_str().unwrap_or("linux"),
                p["architecture"].as_str().unwrap_or("?"),
            ),
            None => continue,
        };
        if m_os == "unknown" && m_arch == "unknown" {
            continue; // attestation manifest, not a runnable image
        }
        available.push(format!("{m_os}/{m_arch}"));
        if m_os == os && m_arch == arch {
            return Ok(m.clone());
        }
    }
    // A single platform-less descriptor (as write_layout produces) is the
    // image itself.
    let platformless: Vec<_> = manifests
        .iter()
        .filter(|m| m.get("platform").is_none())
        .collect();
    if available.is_empty() && platformless.len() == 1 {
        return Ok(platformless[0].clone());
    }
    Err(PullError::InvalidResponse(format!(
        "no manifest for {os}/{arch} in image index (available: {})",
        available.join(", ")
    )))
}

/// Parses `Bearer realm="...",service="...",scope="..."` challenge params.
fn parse_bearer_challenge(challenge: &str) -> Option<BTreeMap<String, String>> {
    let rest = challenge.trim().strip_prefix("Bearer")?;
    if !rest.is_empty() && !rest.starts_with([' ', '\t']) {
        return None;
    }
    let mut params = BTreeMap::new();
    let mut rest = rest.trim();
    while !rest.is_empty() {
        let (key, after) = rest.split_once('=')?;
        let after = after.trim_start();
        let (value, tail) = if let Some(quoted) = after.strip_prefix('"') {
            let end = quoted.find('"')?;
            (&quoted[..end], &quoted[end + 1..])
        } else {
            match after.find(',') {
                Some(end) => (&after[..end], &after[end..]),
                None => (after, ""),
            }
        };
        params.insert(key.trim().to_ascii_lowercase(), value.to_owned());
        rest = tail.trim_start_matches([',', ' ', '\t']);
    }
    Some(params)
}

fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Origin (scheme and host, lowercased) of an absolute URL, for the
/// redirect token-drop rule: the token survives only a same-origin
/// redirect, so an https -> http downgrade drops it even on one host.
fn url_origin(url: &str) -> String {
    let scheme = url.split_once("://").map_or("", |(scheme, _)| scheme);
    format!(
        "{}://{}",
        scheme.to_ascii_lowercase(),
        url_host(url).to_ascii_lowercase()
    )
}

/// Whether credentials may be sent to `url`: https anywhere, http only
/// to a loopback host (the local-registry convention). A server-chosen
/// realm or redirect must not downgrade the password to plaintext.
fn url_allows_credentials(url: &str) -> bool {
    if url.starts_with("https://") {
        return true;
    }
    let host = url_host(url);
    let host = host.rsplit_once(':').map_or(host, |(h, _)| {
        if h.ends_with(']') || !h.contains(':') {
            h
        } else {
            host
        }
    });
    url.starts_with("http://") && matches!(host, "localhost" | "127.0.0.1" | "[::1]")
}

/// Host part of an absolute URL, for the redirect token-drop rule.
fn url_host(url: &str) -> &str {
    let after_scheme = url.split_once("://").map_or(url, |(_, rest)| rest);
    let end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    &after_scheme[..end]
}

/// Resolves a redirect `Location` against the current URL (absolute,
/// scheme-relative, root-relative and path-relative forms).
fn resolve_redirect(current: &str, location: &str) -> Result<String, PullError> {
    // Location is server-controlled and becomes the next request target:
    // whitespace/control characters (CR/LF, a space splitting the request
    // line) must never reach the transport. Signed URLs are
    // percent-encoded, so this rejects nothing legitimate.
    if location
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(PullError::InvalidResponse(format!(
            "redirect Location {location:?} contains whitespace or control characters"
        )));
    }
    if location.starts_with("http://") || location.starts_with("https://") {
        return Ok(location.to_owned());
    }
    let (scheme, rest) = current.split_once("://").ok_or_else(|| {
        PullError::InvalidResponse(format!("current URL {current:?} is not absolute"))
    })?;
    if let Some(host_path) = location.strip_prefix("//") {
        return Ok(format!("{scheme}://{host_path}"));
    }
    let host = url_host(current);
    if location.starts_with('/') {
        return Ok(format!("{scheme}://{host}{location}"));
    }
    // Path-relative: replace the last path segment of the current URL.
    let path = &rest[host.len()..];
    let dir = path.rfind('/').map_or("/", |i| &path[..=i]);
    Ok(format!("{scheme}://{host}{dir}{location}"))
}

/// The real transport: HTTP/1.1 over TCP, rustls for HTTPS.
#[derive(Debug, Default)]
pub struct HttpTransport;

impl HttpTransport {
    fn open(
        &self,
        url: &str,
        headers: &[(String, String)],
    ) -> Result<StreamingResponse, PullError> {
        let parsed = ParsedUrl::parse(url)?;
        validate_request(&parsed, headers)?;
        let mut stream = parsed.connect()?;
        let mut request = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: fleetr-runtime\r\n\
             Accept-Encoding: identity\r\nConnection: close\r\n",
            parsed.path_and_query, parsed.host_header
        );
        for (name, value) in headers {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        request.push_str("\r\n");
        stream
            .write_all(request.as_bytes())
            .map_err(|e| PullError::Network(format!("sending request to {url}: {e}")))?;
        let mut reader = BufReader::new(stream);
        let (status, headers) = read_response_head(&mut reader, url)?;
        let body = BodyReader::new(reader, status, &headers, url)?;
        Ok(StreamingResponse {
            status,
            headers,
            body: Box::new(body),
        })
    }
}

impl Transport for HttpTransport {
    fn get(&self, url: &str, headers: &[(String, String)]) -> Result<Response, PullError> {
        let mut response = self.open(url, headers)?;
        let mut body = Vec::new();
        response
            .body
            .read_to_end(&mut body)
            .map_err(|e| PullError::Network(format!("reading response from {url}: {e}")))?;
        Ok(Response {
            status: response.status,
            headers: response.headers,
            body,
        })
    }

    fn get_streaming(
        &self,
        url: &str,
        headers: &[(String, String)],
    ) -> Result<StreamingResponse, PullError> {
        self.open(url, headers)
    }
}

/// Rejects anything that would split the HTTP request when interpolated
/// verbatim: whitespace/control characters in the request target or Host
/// header, a header name that is not an RFC 9110 token, and CR/LF or other
/// control characters (tab excepted) in a header value. Header values and
/// redirect targets are server-controlled (token endpoint JSON, `Location`
/// headers), so this runs before connecting, on every request.
fn validate_request(parsed: &ParsedUrl, headers: &[(String, String)]) -> Result<(), PullError> {
    let bad_target = |what: &str, value: &str| {
        value
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
            .then(|| {
                PullError::InvalidResponse(format!(
                    "request {what} {value:?} contains whitespace or control characters"
                ))
            })
    };
    if let Some(err) = bad_target("target", &parsed.path_and_query) {
        return Err(err);
    }
    if let Some(err) = bad_target("Host header", &parsed.host_header) {
        return Err(err);
    }
    for (name, value) in headers {
        let is_token = !name.is_empty()
            && name.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'!' | b'#'
                            | b'$'
                            | b'%'
                            | b'&'
                            | b'\''
                            | b'*'
                            | b'+'
                            | b'-'
                            | b'.'
                            | b'^'
                            | b'_'
                            | b'`'
                            | b'|'
                            | b'~'
                    )
            });
        if !is_token {
            return Err(PullError::InvalidResponse(format!(
                "request header name {name:?} is not a valid token"
            )));
        }
        if value.chars().any(|c| c.is_control() && c != '\t') {
            return Err(PullError::InvalidResponse(format!(
                "request header {name} value contains control characters"
            )));
        }
    }
    Ok(())
}

struct ParsedUrl {
    https: bool,
    /// Host for DNS/SNI (IPv6 without brackets).
    host: String,
    /// Host as written in the URL (IPv6 with brackets), for the Host header.
    host_header: String,
    port: u16,
    path_and_query: String,
}

impl ParsedUrl {
    fn parse(url: &str) -> Result<Self, PullError> {
        let (scheme, rest) = url
            .split_once("://")
            .ok_or_else(|| PullError::Network(format!("URL {url:?} is not absolute")))?;
        let https = match scheme {
            "https" => true,
            "http" => false,
            other => {
                return Err(PullError::Network(format!(
                    "URL {url:?} has unsupported scheme {other:?}"
                )))
            }
        };
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        // Strip any userinfo; anonymous pull sends none and a redirect
        // target's userinfo must not become a credential.
        let authority = authority.rsplit_once('@').map_or(authority, |(_, a)| a);
        let (host_header, host, port) = if let Some(stripped) = authority.strip_prefix('[') {
            let (addr, tail) = stripped.split_once(']').ok_or_else(|| {
                PullError::Network(format!("URL {url:?} has a malformed IPv6 host"))
            })?;
            let port = match tail.strip_prefix(':') {
                Some(p) => p
                    .parse::<u16>()
                    .map_err(|_| PullError::Network(format!("URL {url:?} has a malformed port")))?,
                None if tail.is_empty() => default_port(https),
                None => {
                    return Err(PullError::Network(format!(
                        "URL {url:?} has a malformed authority"
                    )))
                }
            };
            (format!("[{addr}]"), addr.to_owned(), port)
        } else {
            match authority.rsplit_once(':') {
                Some((host, port)) => (
                    authority.to_owned(),
                    host.to_owned(),
                    port.parse::<u16>().map_err(|_| {
                        PullError::Network(format!("URL {url:?} has a malformed port"))
                    })?,
                ),
                None => (
                    authority.to_owned(),
                    authority.to_owned(),
                    default_port(https),
                ),
            }
        };
        if host.is_empty() {
            return Err(PullError::Network(format!("URL {url:?} has no host")));
        }
        Ok(ParsedUrl {
            https,
            host,
            host_header,
            port,
            path_and_query: path.to_owned(),
        })
    }

    fn connect(&self) -> Result<Box<dyn ReadWrite>, PullError> {
        let addrs: Vec<_> = (self.host.as_str(), self.port)
            .to_socket_addrs()
            .map_err(|e| PullError::Network(format!("resolving {}: {e}", self.host)))?
            .collect();
        if addrs.is_empty() {
            return Err(PullError::Network(format!(
                "resolving {}: no addresses",
                self.host
            )));
        }
        let mut last_err = None;
        let mut tcp = None;
        for addr in &addrs {
            match TcpStream::connect_timeout(addr, Duration::from_secs(15)) {
                Ok(stream) => {
                    tcp = Some(stream);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let tcp = tcp.ok_or_else(|| {
            PullError::Network(format!(
                "connecting to {}:{}: {}",
                self.host,
                self.port,
                last_err.expect("at least one address was tried")
            ))
        })?;
        tcp.set_read_timeout(Some(Duration::from_secs(60)))
            .map_err(|e| PullError::Network(format!("setting read timeout: {e}")))?;
        tcp.set_write_timeout(Some(Duration::from_secs(60)))
            .map_err(|e| PullError::Network(format!("setting write timeout: {e}")))?;
        if !self.https {
            return Ok(Box::new(tcp));
        }
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| PullError::Network(format!("TLS setup for {}: {e}", self.host)))?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let server_name = rustls::pki_types::ServerName::try_from(self.host.clone())
            .map_err(|_| PullError::Network(format!("invalid TLS server name {:?}", self.host)))?;
        let connection = rustls::ClientConnection::new(std::sync::Arc::new(config), server_name)
            .map_err(|e| PullError::Network(format!("TLS setup for {}: {e}", self.host)))?;
        Ok(Box::new(rustls::StreamOwned::new(connection, tcp)))
    }
}

fn default_port(https: bool) -> u16 {
    if https {
        443
    } else {
        80
    }
}

trait ReadWrite: Read + Write + Send {}
impl ReadWrite for TcpStream {}
impl ReadWrite for rustls::StreamOwned<rustls::ClientConnection, TcpStream> {}

/// Reads the status line and headers; the body stays unread in
/// `reader` for [`BodyReader`] to stream.
fn read_response_head(
    reader: &mut impl BufRead,
    url: &str,
) -> Result<(u16, Vec<(String, String)>), PullError> {
    let network = |e: io::Error| PullError::Network(format!("reading response from {url}: {e}"));
    let mut status_line = String::new();
    reader.read_line(&mut status_line).map_err(network)?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .filter(|_| version.starts_with("HTTP/"))
        .ok_or_else(|| {
            PullError::InvalidResponse(format!(
                "response from {url} starts with {status_line:?}, not an HTTP status line"
            ))
        })?;
    let mut headers = Vec::new();
    let mut header_bytes = 0usize;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).map_err(network)?;
        header_bytes += n;
        if header_bytes > 64 * 1024 {
            return Err(PullError::InvalidResponse(format!(
                "response from {url} has more than 64 KiB of headers"
            )));
        }
        let line = line.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            break;
        }
        // Obsolete line folding is not produced by registries; a line
        // without ':' is a malformed response, not a continuation.
        let (name, value) = line.split_once(':').ok_or_else(|| {
            PullError::InvalidResponse(format!("malformed header line {line:?} from {url}"))
        })?;
        headers.push((name.trim().to_owned(), value.trim().to_owned()));
    }
    Ok((status, headers))
}

/// Incremental HTTP/1.1 body reader: `Content-Length`, chunked
/// transfer encoding, or read-until-close, decoded chunk by chunk so
/// a blob download never materializes in memory. Framing errors are
/// `io::Error`s; the pull layer maps them to `PullError::Network`.
struct BodyReader<R: BufRead> {
    reader: R,
    kind: BodyKind,
    url: String,
}

enum BodyKind {
    /// 204/304: no body by definition.
    Empty,
    Length {
        remaining: u64,
    },
    Chunked {
        remaining: u64,
        done: bool,
    },
    UntilClose,
}

impl<R: BufRead> BodyReader<R> {
    fn new(
        reader: R,
        status: u16,
        headers: &[(String, String)],
        url: &str,
    ) -> Result<Self, PullError> {
        let header = |name: &str| {
            headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        };
        let kind = if status == 204 || status == 304 {
            BodyKind::Empty
        } else if header("Transfer-Encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
        {
            BodyKind::Chunked {
                remaining: 0,
                done: false,
            }
        } else if let Some(length) = header("Content-Length") {
            let length: u64 = length.trim().parse().map_err(|_| {
                PullError::InvalidResponse(format!(
                    "malformed Content-Length {length:?} from {url}"
                ))
            })?;
            BodyKind::Length { remaining: length }
        } else {
            BodyKind::UntilClose
        };
        Ok(BodyReader {
            reader,
            kind,
            url: url.to_owned(),
        })
    }
}

impl<R: BufRead> Read for BodyReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        match &mut self.kind {
            BodyKind::Empty => Ok(0),
            BodyKind::Length { remaining } => {
                if *remaining == 0 {
                    return Ok(0);
                }
                let want = (*remaining).min(buf.len() as u64) as usize;
                let n = self.reader.read(&mut buf[..want])?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!("response from {} ended {} bytes early", self.url, remaining),
                    ));
                }
                *remaining -= n as u64;
                Ok(n)
            }
            BodyKind::UntilClose => self.reader.read(buf),
            BodyKind::Chunked { remaining, done } => {
                if *done {
                    return Ok(0);
                }
                if *remaining == 0 {
                    // Next chunk-size line, then that many bytes + CRLF.
                    let mut size_line = String::new();
                    self.reader.read_line(&mut size_line)?;
                    let size = u64::from_str_radix(
                        size_line.trim().split(';').next().unwrap_or("").trim(),
                        16,
                    )
                    .map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("malformed chunk size {size_line:?} from {}", self.url),
                        )
                    })?;
                    if size == 0 {
                        // Trailer headers end with an empty line.
                        loop {
                            let mut trailer = String::new();
                            self.reader.read_line(&mut trailer)?;
                            if trailer.trim().is_empty() {
                                break;
                            }
                        }
                        *done = true;
                        return Ok(0);
                    }
                    *remaining = size;
                }
                let want = (*remaining).min(buf.len() as u64) as usize;
                let n = self.reader.read(&mut buf[..want])?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!("chunked response from {} ended mid-chunk", self.url),
                    ));
                }
                *remaining -= n as u64;
                if *remaining == 0 {
                    let mut crlf = [0u8; 2];
                    self.reader.read_exact(&mut crlf)?;
                    if &crlf != b"\r\n" {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("chunk from {} is not followed by CRLF", self.url),
                        ));
                    }
                }
                Ok(n)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;

    // ---- Reference parsing ----

    #[test]
    fn reference_defaults_and_forms() {
        let cases = [
            // (input, registry, repository, tag, digest)
            (
                "alpine",
                "docker.io",
                "library/alpine",
                Some("latest"),
                None,
            ),
            (
                "alpine:3.20",
                "docker.io",
                "library/alpine",
                Some("3.20"),
                None,
            ),
            ("user/app", "docker.io", "user/app", Some("latest"), None),
            (
                "docker.io/user/app:v1",
                "docker.io",
                "user/app",
                Some("v1"),
                None,
            ),
            (
                "index.docker.io/alpine",
                "docker.io",
                "library/alpine",
                Some("latest"),
                None,
            ),
            (
                "ghcr.io/owner/app",
                "ghcr.io",
                "owner/app",
                Some("latest"),
                None,
            ),
            (
                "localhost:5000/app:dev",
                "localhost:5000",
                "app",
                Some("dev"),
                None,
            ),
            (
                "myreg.example.com:8443/a/b/c:1.2.3-rc.1",
                "myreg.example.com:8443",
                "a/b/c",
                Some("1.2.3-rc.1"),
                None,
            ),
            (
                "example.com/a__b/c--d/e.f",
                "example.com",
                "a__b/c--d/e.f",
                Some("latest"),
                None,
            ),
        ];
        for (input, registry, repository, tag, digest) in cases {
            let r = ImageReference::parse(input).unwrap();
            assert_eq!(
                (
                    r.registry.as_str(),
                    r.repository.as_str(),
                    r.tag.as_deref(),
                    r.digest.as_deref()
                ),
                (registry, repository, tag, digest),
                "{input}"
            );
        }
        let digest = format!("sha256:{}", "a".repeat(64));
        let r = ImageReference::parse(&format!("alpine@{digest}")).unwrap();
        assert_eq!(r.tag, None);
        assert_eq!(r.manifest_reference(), digest);
        let r = ImageReference::parse(&format!("alpine:3.20@{digest}")).unwrap();
        assert_eq!(r.tag.as_deref(), Some("3.20"));
        assert_eq!(r.manifest_reference(), digest);
        assert_eq!(
            r.to_string(),
            format!("docker.io/library/alpine:3.20@{digest}")
        );
    }

    #[test]
    fn docker_hub_api_host_is_registry_1() {
        // Every Docker Hub spelling must address the real registry API
        // host, not docker.io (which redirects /v2/ to www.docker.com
        // HTML; fleetr-runtime#49), while the canonical registry name
        // stays docker.io.
        for input in [
            "nginx",
            "docker.io/library/nginx",
            "index.docker.io/library/nginx",
            "registry-1.docker.io/library/nginx",
        ] {
            let r = ImageReference::parse(input).unwrap();
            assert_eq!(r.registry, "docker.io", "{input}");
            assert_eq!(r.base_url(), "https://registry-1.docker.io", "{input}");
        }
        // Other registries keep addressing their own host.
        let r = ImageReference::parse("ghcr.io/owner/app").unwrap();
        assert_eq!(r.base_url(), "https://ghcr.io");
        let r = ImageReference::parse("localhost:5000/app").unwrap();
        assert_eq!(r.base_url(), "http://localhost:5000");
    }

    #[test]
    fn reference_rejects_malformed() {
        let digest64 = "a".repeat(64);
        let bad = [
            "".to_owned(),
            "   ".to_owned(),
            "Alpine".to_owned(), // uppercase repository
            "user/App".to_owned(),
            "ghcr.io/Owner/app".to_owned(),
            "-app".to_owned(), // component starts with separator
            "app-".to_owned(),
            "a//b".to_owned(), // empty component
            "example.com/".to_owned(),
            "/app".to_owned(),
            "app:".to_owned(),    // empty tag
            "app:-v1".to_owned(), // tag must not start with '-'
            "app:.v1".to_owned(),
            format!("app:{}", "t".repeat(129)),
            "app@sha256:abc".to_owned(),              // short digest
            format!("app@sha256:{}", "A".repeat(64)), // uppercase hex
            format!("app@sha512:{digest64}"),         // unsupported algorithm
            "app@".to_owned(),
            "@sha256:".to_owned() + &digest64,
            "EXAMPLE.com/app".to_owned(),   // uppercase registry host
            "example.com:0/app".to_owned(), // port 0
            "example.com:99999/app".to_owned(),
            "example.com:notaport/app".to_owned(),
            "app name".to_owned(),
            "a..b/app".to_owned(), // '..' in repository component
            "example.com/a___b".to_owned(),
        ];
        for input in &bad {
            match ImageReference::parse(input) {
                Err(PullError::InvalidReference(msg)) => {
                    assert!(!msg.is_empty(), "{input:?}")
                }
                other => panic!("{input:?} should be InvalidReference, got {other:?}"),
            }
        }
    }

    // ---- Fixture transport ----

    type RecordedRequest = (String, Vec<(String, String)>);

    struct Fixture {
        routes: RefCell<BTreeMap<String, VecDeque<Response>>>,
        requests: RefCell<Vec<RecordedRequest>>,
    }

    impl Fixture {
        fn new() -> Self {
            Fixture {
                routes: RefCell::new(BTreeMap::new()),
                requests: RefCell::new(Vec::new()),
            }
        }
        fn route(&self, url: &str, response: Response) {
            self.routes
                .borrow_mut()
                .entry(url.to_owned())
                .or_default()
                .push_back(response);
        }
        fn requested(&self) -> Vec<String> {
            self.requests
                .borrow()
                .iter()
                .map(|(url, _)| url.clone())
                .collect()
        }
        fn header_sent(&self, url_part: &str, name: &str) -> Option<String> {
            self.requests
                .borrow()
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
            self.requests
                .borrow_mut()
                .push((url.to_owned(), headers.to_vec()));
            self.routes
                .borrow_mut()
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

    fn status(code: u16, headers: Vec<(String, String)>) -> Response {
        Response {
            status: code,
            headers,
            body: vec![],
        }
    }

    /// Builds config+layer+manifest bytes for a one-file image and returns
    /// (manifest, config, layer) as (digest, bytes) pairs.
    fn image_parts() -> [(String, Vec<u8>); 3] {
        let layer = oci::single_file_tar("hello", b"#!/bin/sh\necho hi\n").unwrap();
        let config = serde_json::to_vec(&serde_json::json!({
            "architecture": "amd64",
            "os": "linux",
            "config": { "Entrypoint": ["/hello"] },
            "rootfs": { "type": "layers", "diff_ids": [oci::digest(&layer)] },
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
                "digest": oci::digest(&layer),
                "size": layer.len(),
            }],
        }))
        .unwrap();
        [
            (oci::digest(&manifest), manifest),
            (oci::digest(&config), config),
            (oci::digest(&layer), layer),
        ]
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "fleetr-runtime-registry-test-{}-{tag}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    const BASE: &str = "https://ghcr.io/v2/owner/app";

    fn route_image(fixture: &Fixture, manifest_ref: &str) -> [(String, Vec<u8>); 3] {
        let parts = image_parts();
        fixture.route(
            &format!("{BASE}/manifests/{manifest_ref}"),
            ok(parts[0].1.clone()),
        );
        fixture.route(
            &format!("{BASE}/blobs/{}", parts[1].0),
            ok(parts[1].1.clone()),
        );
        fixture.route(
            &format!("{BASE}/blobs/{}", parts[2].0),
            ok(parts[2].1.clone()),
        );
        parts
    }

    #[test]
    fn pull_writes_a_layout_that_unpacks() {
        let fixture = Fixture::new();
        let parts = route_image(&fixture, "latest");
        let dir = temp_dir("happy");
        let reference = ImageReference::parse("ghcr.io/owner/app").unwrap();
        let pulled = pull_for_platform(&fixture, &reference, &dir, "linux", "amd64").unwrap();
        assert_eq!(pulled.manifest_digest, parts[0].0);
        for (digest, _) in &parts {
            assert!(dir.join("blobs/sha256").join(&digest[7..]).exists());
        }
        // The point of the layout: fleetr-runtime#21 can unpack it.
        let rootfs = dir.join("rootfs");
        let unpacked = oci::unpack_layout(&dir, &rootfs).unwrap();
        assert_eq!(unpacked.config.entrypoint, vec!["/hello".to_owned()]);
        assert!(rootfs.join("hello").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pull_answers_anonymous_token_challenge() {
        let fixture = Fixture::new();
        let parts = image_parts();
        fixture.route(
            &format!("{BASE}/manifests/latest"),
            status(
                401,
                vec![(
                    "WWW-Authenticate".to_owned(),
                    "Bearer realm=\"https://ghcr.io/token\",service=\"ghcr.io\",\
                     scope=\"repository:owner/app:pull\""
                        .to_owned(),
                )],
            ),
        );
        fixture.route(
            "https://ghcr.io/token?service=ghcr.io&scope=repository%3Aowner%2Fapp%3Apull",
            ok(br#"{"token":"anon-token"}"#.to_vec()),
        );
        fixture.route(&format!("{BASE}/manifests/latest"), ok(parts[0].1.clone()));
        fixture.route(
            &format!("{BASE}/blobs/{}", parts[1].0),
            ok(parts[1].1.clone()),
        );
        fixture.route(
            &format!("{BASE}/blobs/{}", parts[2].0),
            ok(parts[2].1.clone()),
        );
        let dir = temp_dir("token");
        let reference = ImageReference::parse("ghcr.io/owner/app").unwrap();
        pull_for_platform(&fixture, &reference, &dir, "linux", "amd64").unwrap();
        assert_eq!(
            fixture
                .header_sent("/manifests/latest", "Authorization")
                .as_deref(),
            Some("Bearer anon-token")
        );
        // The token is reused for blobs without another challenge round.
        assert_eq!(
            fixture.header_sent("/blobs/", "Authorization").as_deref(),
            Some("Bearer anon-token")
        );
        assert_eq!(
            fixture
                .requested()
                .iter()
                .filter(|u| u.contains("/token"))
                .count(),
            1
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pull_selects_host_arch_from_multi_arch_index() {
        let fixture = Fixture::new();
        let parts = image_parts();
        let other_manifest = br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","size":2},"layers":[]}"#.to_vec();
        let index = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": oci::INDEX_MEDIA_TYPE,
            "manifests": [
                { "mediaType": oci::MANIFEST_MEDIA_TYPE,
                  "digest": oci::digest(&other_manifest), "size": other_manifest.len(),
                  "platform": { "architecture": "arm64", "os": "linux" } },
                { "mediaType": oci::MANIFEST_MEDIA_TYPE,
                  "digest": format!("sha256:{}", "f".repeat(64)), "size": 10,
                  "platform": { "architecture": "unknown", "os": "unknown" },
                  "annotations": { "vnd.docker.reference.type": "attestation-manifest" } },
                { "mediaType": oci::MANIFEST_MEDIA_TYPE,
                  "digest": parts[0].0, "size": parts[0].1.len(),
                  "platform": { "architecture": "amd64", "os": "linux" } },
            ],
        }))
        .unwrap();
        fixture.route(&format!("{BASE}/manifests/latest"), ok(index));
        fixture.route(
            &format!("{BASE}/manifests/{}", parts[0].0),
            ok(parts[0].1.clone()),
        );
        fixture.route(
            &format!("{BASE}/blobs/{}", parts[1].0),
            ok(parts[1].1.clone()),
        );
        fixture.route(
            &format!("{BASE}/blobs/{}", parts[2].0),
            ok(parts[2].1.clone()),
        );
        let dir = temp_dir("index");
        let reference = ImageReference::parse("ghcr.io/owner/app").unwrap();
        let pulled = pull_for_platform(&fixture, &reference, &dir, "linux", "amd64").unwrap();
        assert_eq!(pulled.manifest_digest, parts[0].0);
        // The arm64 manifest was never fetched.
        assert!(!fixture
            .requested()
            .iter()
            .any(|u| u.contains(&oci::digest(&other_manifest))));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pull_rejects_digest_mismatched_blob_and_stores_nothing() {
        let fixture = Fixture::new();
        let parts = image_parts();
        fixture.route(&format!("{BASE}/manifests/latest"), ok(parts[0].1.clone()));
        fixture.route(
            &format!("{BASE}/blobs/{}", parts[1].0),
            ok(parts[1].1.clone()),
        );
        // Layer bytes that do not hash to the layer digest (same length,
        // so only the digest check can catch it).
        let mut corrupted = parts[2].1.clone();
        corrupted[600] ^= 0xff;
        fixture.route(&format!("{BASE}/blobs/{}", parts[2].0), ok(corrupted));
        let dir = temp_dir("mismatch");
        let reference = ImageReference::parse("ghcr.io/owner/app").unwrap();
        let err = pull_for_platform(&fixture, &reference, &dir, "linux", "amd64").unwrap_err();
        assert!(
            matches!(&err, PullError::DigestMismatch { expected, .. } if *expected == parts[2].0),
            "{err:?}"
        );
        // Nothing was stored: no layout files at all.
        assert!(!dir.join("index.json").exists());
        assert!(!dir.join("blobs").exists());
        // And no staging/temp file was left behind either.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A blob body generated on the fly (never materialized), counting
    /// how many bytes the pull actually consumed. Optionally fails
    /// mid-stream, simulating a dropped connection.
    struct PatternReader {
        pos: u64,
        len: u64,
        fail_after: Option<u64>,
        served: std::sync::Arc<AtomicU64>,
    }

    impl Read for PatternReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.fail_after.is_some_and(|limit| self.pos >= limit) {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "connection dropped mid-blob",
                ));
            }
            let n = ((self.len - self.pos).min(buf.len() as u64)) as usize;
            for (i, byte) in buf[..n].iter_mut().enumerate() {
                *byte = ((self.pos + i as u64) % 251) as u8;
            }
            self.pos += n as u64;
            self.served.fetch_add(n as u64, Ordering::Relaxed);
            Ok(n)
        }
    }

    fn pattern_digest(len: u64) -> String {
        use sha2::{Digest as _, Sha256};
        let mut hasher = Sha256::new();
        let mut pos = 0u64;
        let mut buf = [0u8; 8192];
        while pos < len {
            let n = ((len - pos).min(buf.len() as u64)) as usize;
            for (i, byte) in buf[..n].iter_mut().enumerate() {
                *byte = ((pos + i as u64) % 251) as u8;
            }
            hasher.update(&buf[..n]);
            pos += n as u64;
        }
        format!(
            "sha256:{}",
            hasher
                .finalize()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        )
    }

    /// Serves a manifest + config from memory and one layer only via
    /// `get_streaming`: a pull that fetched blobs through `get` (the
    /// in-memory path) would fail, so these tests pin the streaming
    /// path, not just its result.
    struct StreamingFixture {
        manifest: Vec<u8>,
        config: Vec<u8>,
        config_digest: String,
        layer_digest: String,
        layer_served_len: u64,
        fail_after: Option<u64>,
        served: std::sync::Arc<AtomicU64>,
    }

    impl StreamingFixture {
        fn new(layer_descriptor_size: u64, layer_served_len: u64) -> Self {
            let config = br#"{"architecture":"amd64","os":"linux"}"#.to_vec();
            let layer_digest = pattern_digest(layer_descriptor_size);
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
                    "digest": layer_digest,
                    "size": layer_descriptor_size,
                }],
            }))
            .unwrap();
            StreamingFixture {
                manifest,
                config_digest: oci::digest(&config),
                config,
                layer_digest,
                layer_served_len,
                fail_after: None,
                served: std::sync::Arc::new(AtomicU64::new(0)),
            }
        }
    }

    impl Transport for StreamingFixture {
        fn get(&self, url: &str, _headers: &[(String, String)]) -> Result<Response, PullError> {
            if url.contains("/manifests/") {
                Ok(ok(self.manifest.clone()))
            } else if url.ends_with(&self.config_digest) {
                Ok(ok(self.config.clone()))
            } else {
                Err(PullError::Network(format!(
                    "layer must be fetched streaming, not via get: {url}"
                )))
            }
        }

        fn get_streaming(
            &self,
            url: &str,
            headers: &[(String, String)],
        ) -> Result<StreamingResponse, PullError> {
            if url.ends_with(&self.layer_digest) {
                Ok(StreamingResponse {
                    status: 200,
                    headers: vec![],
                    body: Box::new(PatternReader {
                        pos: 0,
                        len: self.layer_served_len,
                        fail_after: self.fail_after,
                        served: self.served.clone(),
                    }),
                })
            } else {
                let response = self.get(url, headers)?;
                Ok(StreamingResponse {
                    status: response.status,
                    headers: response.headers,
                    body: Box::new(io::Cursor::new(response.body)),
                })
            }
        }
    }

    #[test]
    fn pull_streams_large_blob_to_disk() {
        // Well past the 64 KiB streaming buffer: the layer is generated
        // chunk by chunk and must land in the layout byte-exact.
        let layer_len = 4 * 1024 * 1024 + 12_345;
        let fixture = StreamingFixture::new(layer_len, layer_len);
        let dir = temp_dir("stream-large");
        let reference = ImageReference::parse("ghcr.io/owner/app").unwrap();
        let pulled = pull_for_platform(&fixture, &reference, &dir, "linux", "amd64").unwrap();
        assert_eq!(fixture.served.load(Ordering::Relaxed), layer_len);
        let stored = dir
            .join("blobs/sha256")
            .join(&fixture.layer_digest["sha256:".len()..]);
        assert_eq!(std::fs::metadata(&stored).unwrap().len(), layer_len);
        assert_eq!(
            oci::digest(&std::fs::read(&stored).unwrap()),
            fixture.layer_digest
        );
        assert!(pulled.blobs.contains(&fixture.layer_digest));
        // No staging directory remains after success.
        assert!(!std::fs::read_dir(&dir).unwrap().any(|e| e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".tmp")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pull_aborts_oversize_blob_stream_and_cleans_up() {
        // Descriptor declares 100_000 bytes; the registry tries to send
        // 5 MB. The pull must abort once the cap is exceeded instead of
        // consuming (or storing) the whole body.
        let fixture = StreamingFixture::new(100_000, 5_000_000);
        let dir = temp_dir("stream-oversize");
        let reference = ImageReference::parse("ghcr.io/owner/app").unwrap();
        let err = pull_for_platform(&fixture, &reference, &dir, "linux", "amd64").unwrap_err();
        assert!(
            matches!(&err, PullError::InvalidResponse(m) if m.contains("descriptor size 100000")),
            "{err:?}"
        );
        let served = fixture.served.load(Ordering::Relaxed);
        assert!(
            served <= 100_000 + 64 * 1024,
            "aborted late: consumed {served} of 5000000 bytes"
        );
        // Neither a cache entry nor a temp file remains.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pull_cleans_up_when_blob_stream_is_interrupted() {
        let mut fixture = StreamingFixture::new(1_000_000, 1_000_000);
        fixture.fail_after = Some(10_000);
        let dir = temp_dir("stream-interrupted");
        let reference = ImageReference::parse("ghcr.io/owner/app").unwrap();
        let err = pull_for_platform(&fixture, &reference, &dir, "linux", "amd64").unwrap_err();
        assert!(matches!(&err, PullError::Network(_)), "{err:?}");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pull_follows_blob_redirect_without_leaking_token() {
        let fixture = Fixture::new();
        let parts = image_parts();
        fixture.route(
            &format!("{BASE}/manifests/latest"),
            status(
                401,
                vec![(
                    "WWW-Authenticate".to_owned(),
                    "Bearer realm=\"https://ghcr.io/token\",service=\"ghcr.io\"".to_owned(),
                )],
            ),
        );
        fixture.route(
            "https://ghcr.io/token?service=ghcr.io&scope=repository%3Aowner%2Fapp%3Apull",
            ok(br#"{"access_token":"anon-token"}"#.to_vec()),
        );
        fixture.route(&format!("{BASE}/manifests/latest"), ok(parts[0].1.clone()));
        fixture.route(
            &format!("{BASE}/blobs/{}", parts[1].0),
            ok(parts[1].1.clone()),
        );
        fixture.route(
            &format!("{BASE}/blobs/{}", parts[2].0),
            status(
                307,
                vec![(
                    "Location".to_owned(),
                    "https://storage.example.com/blob?sig=abc".to_owned(),
                )],
            ),
        );
        fixture.route(
            "https://storage.example.com/blob?sig=abc",
            ok(parts[2].1.clone()),
        );
        let dir = temp_dir("redirect");
        let reference = ImageReference::parse("ghcr.io/owner/app").unwrap();
        pull_for_platform(&fixture, &reference, &dir, "linux", "amd64").unwrap();
        assert_eq!(
            fixture.header_sent("storage.example.com", "Authorization"),
            None,
            "registry token must not leak to the storage backend"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pull_drops_token_on_same_host_https_to_http_redirect() {
        // Same host is not enough: an https -> http redirect would send
        // the bearer token in plaintext, so it is dropped. A same-origin
        // (https -> https, same host) redirect keeps it.
        for (location, expect_token) in [
            ("http://ghcr.io/blob?sig=abc", None),
            ("https://ghcr.io/blob?sig=abc", Some("Bearer anon-token")),
        ] {
            let fixture = Fixture::new();
            let parts = image_parts();
            fixture.route(
                &format!("{BASE}/manifests/latest"),
                status(
                    401,
                    vec![(
                        "WWW-Authenticate".to_owned(),
                        "Bearer realm=\"https://ghcr.io/token\",service=\"ghcr.io\"".to_owned(),
                    )],
                ),
            );
            fixture.route(
                "https://ghcr.io/token?service=ghcr.io&scope=repository%3Aowner%2Fapp%3Apull",
                ok(br#"{"token":"anon-token"}"#.to_vec()),
            );
            fixture.route(&format!("{BASE}/manifests/latest"), ok(parts[0].1.clone()));
            fixture.route(
                &format!("{BASE}/blobs/{}", parts[1].0),
                ok(parts[1].1.clone()),
            );
            fixture.route(
                &format!("{BASE}/blobs/{}", parts[2].0),
                status(307, vec![("Location".to_owned(), location.to_owned())]),
            );
            fixture.route(location, ok(parts[2].1.clone()));
            let dir = temp_dir("redirect-downgrade");
            let reference = ImageReference::parse("ghcr.io/owner/app").unwrap();
            pull_for_platform(&fixture, &reference, &dir, "linux", "amd64").unwrap();
            assert_eq!(
                fixture.header_sent(location, "Authorization").as_deref(),
                expect_token,
                "redirect to {location}"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn pull_distinguishes_not_found_auth_and_network() {
        let reference = ImageReference::parse("ghcr.io/owner/app").unwrap();
        let dir = temp_dir("errors");

        let fixture = Fixture::new();
        fixture.route(&format!("{BASE}/manifests/latest"), status(404, vec![]));
        let err = pull_for_platform(&fixture, &reference, &dir, "linux", "amd64").unwrap_err();
        assert!(matches!(err, PullError::NotFound(_)), "{err:?}");

        // Basic challenge: anonymous pull cannot answer it.
        let fixture = Fixture::new();
        fixture.route(
            &format!("{BASE}/manifests/latest"),
            status(
                401,
                vec![(
                    "WWW-Authenticate".to_owned(),
                    "Basic realm=\"x\"".to_owned(),
                )],
            ),
        );
        let err = pull_for_platform(&fixture, &reference, &dir, "linux", "amd64").unwrap_err();
        assert!(matches!(err, PullError::Auth(_)), "{err:?}");

        // Token obtained but still refused.
        let fixture = Fixture::new();
        fixture.route(
            &format!("{BASE}/manifests/latest"),
            status(
                401,
                vec![(
                    "WWW-Authenticate".to_owned(),
                    "Bearer realm=\"https://ghcr.io/token\"".to_owned(),
                )],
            ),
        );
        fixture.route(
            "https://ghcr.io/token?scope=repository%3Aowner%2Fapp%3Apull",
            ok(br#"{"token":"t"}"#.to_vec()),
        );
        fixture.route(&format!("{BASE}/manifests/latest"), status(403, vec![]));
        let err = pull_for_platform(&fixture, &reference, &dir, "linux", "amd64").unwrap_err();
        assert!(matches!(err, PullError::Auth(_)), "{err:?}");

        // Registry 5xx and transport failure are network errors.
        let fixture = Fixture::new();
        fixture.route(&format!("{BASE}/manifests/latest"), status(503, vec![]));
        let err = pull_for_platform(&fixture, &reference, &dir, "linux", "amd64").unwrap_err();
        assert!(matches!(err, PullError::Network(_)), "{err:?}");
        let fixture = Fixture::new(); // no routes: transport failure
        let err = pull_for_platform(&fixture, &reference, &dir, "linux", "amd64").unwrap_err();
        assert!(matches!(err, PullError::Network(_)), "{err:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pull_rejects_manifest_that_does_not_match_pinned_digest() {
        let fixture = Fixture::new();
        let parts = image_parts();
        let pinned = format!("sha256:{}", "b".repeat(64));
        // Registry serves a different manifest than the pinned digest.
        fixture.route(
            &format!("{BASE}/manifests/{pinned}"),
            ok(parts[0].1.clone()),
        );
        let dir = temp_dir("pinned");
        let reference = ImageReference::parse(&format!("ghcr.io/owner/app@{pinned}")).unwrap();
        let err = pull_for_platform(&fixture, &reference, &dir, "linux", "amd64").unwrap_err();
        assert!(
            matches!(&err, PullError::DigestMismatch { expected, .. } if *expected == pinned),
            "{err:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pull_errors_when_index_has_no_host_platform() {
        let fixture = Fixture::new();
        let index = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": oci::INDEX_MEDIA_TYPE,
            "manifests": [{
                "mediaType": oci::MANIFEST_MEDIA_TYPE,
                "digest": format!("sha256:{}", "c".repeat(64)), "size": 10,
                "platform": { "architecture": "s390x", "os": "linux" },
            }],
        }))
        .unwrap();
        fixture.route(&format!("{BASE}/manifests/latest"), ok(index));
        let dir = temp_dir("noplatform");
        let reference = ImageReference::parse("ghcr.io/owner/app").unwrap();
        let err = pull_for_platform(&fixture, &reference, &dir, "linux", "amd64").unwrap_err();
        assert!(
            matches!(&err, PullError::InvalidResponse(m) if m.contains("linux/s390x")),
            "{err:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A two-arch index over `parts` (amd64) and a dummy arm64 manifest.
    fn multi_arch_index(parts: &[(String, Vec<u8>); 3]) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": oci::INDEX_MEDIA_TYPE,
            "manifests": [
                { "mediaType": oci::MANIFEST_MEDIA_TYPE,
                  "digest": format!("sha256:{}", "d".repeat(64)), "size": 10,
                  "platform": { "architecture": "arm64", "os": "linux" } },
                { "mediaType": oci::MANIFEST_MEDIA_TYPE,
                  "digest": parts[0].0, "size": parts[0].1.len(),
                  "platform": { "architecture": "amd64", "os": "linux" } },
            ],
        }))
        .unwrap()
    }

    #[test]
    fn pull_pinned_by_index_digest_selects_host_manifest() {
        // The digest users pin for a multi-arch image is the index digest,
        // which differs from the selected manifest digest.
        let fixture = Fixture::new();
        let parts = image_parts();
        let index = multi_arch_index(&parts);
        let index_digest = oci::digest(&index);
        fixture.route(&format!("{BASE}/manifests/{index_digest}"), ok(index));
        fixture.route(
            &format!("{BASE}/manifests/{}", parts[0].0),
            ok(parts[0].1.clone()),
        );
        fixture.route(
            &format!("{BASE}/blobs/{}", parts[1].0),
            ok(parts[1].1.clone()),
        );
        fixture.route(
            &format!("{BASE}/blobs/{}", parts[2].0),
            ok(parts[2].1.clone()),
        );
        let dir = temp_dir("index-pinned");
        let reference =
            ImageReference::parse(&format!("ghcr.io/owner/app@{index_digest}")).unwrap();
        let pulled = pull_for_platform(&fixture, &reference, &dir, "linux", "amd64").unwrap();
        assert_eq!(pulled.manifest_digest, parts[0].0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pull_rejects_index_bytes_not_matching_pinned_digest() {
        let fixture = Fixture::new();
        let parts = image_parts();
        let index = multi_arch_index(&parts);
        let pinned = format!("sha256:{}", "b".repeat(64));
        // Registry serves an index whose bytes are not the pinned digest;
        // platform selection must not trust it.
        fixture.route(&format!("{BASE}/manifests/{pinned}"), ok(index.clone()));
        let dir = temp_dir("index-pinned-mismatch");
        let reference = ImageReference::parse(&format!("ghcr.io/owner/app@{pinned}")).unwrap();
        let err = pull_for_platform(&fixture, &reference, &dir, "linux", "amd64").unwrap_err();
        assert!(
            matches!(&err, PullError::DigestMismatch { expected, actual }
                if *expected == pinned && *actual == oci::digest(&index)),
            "{err:?}"
        );
        assert!(!fixture.requested().iter().any(|u| u.contains(&parts[0].0)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pull_rejects_non_digest_index_descriptor() {
        // A pinned index whose selected descriptor digest is tag-like
        // must not recurse into fetching that tag: the pin would no
        // longer bind the pulled manifest. The registry would happily
        // serve a manifest under "latest"; it must never be asked.
        let dir = temp_dir("index-bad-descriptor");
        for bad_digest in ["latest", "sha256:not-hex", "../latest"] {
            let fixture = Fixture::new();
            let parts = image_parts();
            let index = serde_json::to_vec(&serde_json::json!({
                "schemaVersion": 2,
                "mediaType": oci::INDEX_MEDIA_TYPE,
                "manifests": [{
                    "mediaType": oci::MANIFEST_MEDIA_TYPE,
                    "digest": bad_digest, "size": parts[0].1.len(),
                    "platform": { "architecture": "amd64", "os": "linux" },
                }],
            }))
            .unwrap();
            let index_digest = oci::digest(&index);
            fixture.route(&format!("{BASE}/manifests/{index_digest}"), ok(index));
            fixture.route(&format!("{BASE}/manifests/latest"), ok(parts[0].1.clone()));
            let reference =
                ImageReference::parse(&format!("ghcr.io/owner/app@{index_digest}")).unwrap();
            let err = pull_for_platform(&fixture, &reference, &dir, "linux", "amd64").unwrap_err();
            assert!(
                matches!(&err, PullError::InvalidResponse(m) if m.contains(bad_digest)),
                "{bad_digest:?}: {err:?}"
            );
            assert_eq!(
                fixture.requested(),
                vec![format!("{BASE}/manifests/{index_digest}")],
                "{bad_digest:?}: descriptor must be rejected before recursing"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pull_rejects_crlf_in_token_and_redirect_location() {
        let reference = ImageReference::parse("ghcr.io/owner/app").unwrap();
        let dir = temp_dir("crlf");

        // Token endpoint returns a token that would split the
        // Authorization header.
        let fixture = Fixture::new();
        fixture.route(
            &format!("{BASE}/manifests/latest"),
            status(
                401,
                vec![(
                    "WWW-Authenticate".to_owned(),
                    "Bearer realm=\"https://ghcr.io/token\"".to_owned(),
                )],
            ),
        );
        fixture.route(
            "https://ghcr.io/token?scope=repository%3Aowner%2Fapp%3Apull",
            ok(br#"{"token":"x\r\nInjected: 1"}"#.to_vec()),
        );
        let err = pull_for_platform(&fixture, &reference, &dir, "linux", "amd64").unwrap_err();
        assert!(matches!(err, PullError::InvalidResponse(_)), "{err:?}");

        // Blob redirect Location carrying CRLF / a space.
        for location in [
            "https://storage.example.com/blob\r\nInjected: 1",
            "https://storage.example.com/blob x",
        ] {
            let fixture = Fixture::new();
            let parts = image_parts();
            fixture.route(&format!("{BASE}/manifests/latest"), ok(parts[0].1.clone()));
            fixture.route(
                &format!("{BASE}/blobs/{}", parts[1].0),
                status(307, vec![("Location".to_owned(), location.to_owned())]),
            );
            let err = pull_for_platform(&fixture, &reference, &dir, "linux", "amd64").unwrap_err();
            assert!(
                matches!(err, PullError::InvalidResponse(_)),
                "{location:?}: {err:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_transport_rejects_request_splitting_before_connecting() {
        let transport = HttpTransport;
        // Port 9 (discard) on loopback: if validation regressed, these
        // would fail as Network (connection refused), not InvalidResponse.
        let cases: Vec<(String, Vec<(String, String)>)> = vec![
            ("http://127.0.0.1:9/a b".to_owned(), vec![]),
            ("http://127.0.0.1:9/a\r\nInjected: 1".to_owned(), vec![]),
            (
                "http://127.0.0.1:9/ok".to_owned(),
                vec![(
                    "Authorization".to_owned(),
                    "Bearer x\r\nInjected: 1".to_owned(),
                )],
            ),
            (
                "http://127.0.0.1:9/ok".to_owned(),
                vec![("X-Bad\r\nInjected".to_owned(), "1".to_owned())],
            ),
            ("http://exa mple.com/ok".to_owned(), vec![]),
        ];
        for (url, headers) in cases {
            let err = transport.get(&url, &headers).unwrap_err();
            assert!(
                matches!(err, PullError::InvalidResponse(_)),
                "{url:?} {headers:?}: {err:?}"
            );
        }
    }

    // ---- Real HTTP transport against a local fixture server ----

    #[test]
    fn http_transport_reads_chunked_and_content_length_bodies() {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for response in [
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\
                 WWW-Authenticate: Bearer realm=\"x\"\r\n\r\n\
                 5\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: 1\r\n\r\n",
                "HTTP/1.1 307 Temporary Redirect\r\nContent-Length: 0\r\n\
                 Location: /elsewhere\r\n\r\n",
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request = String::new();
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line.trim().is_empty() {
                        break;
                    }
                    request.push_str(&line);
                }
                seen.push(request);
                stream.write_all(response.as_bytes()).unwrap();
            }
            seen
        });
        let transport = HttpTransport;
        let response = transport
            .get(
                &format!("http://{addr}/v2/owner/app/manifests/latest"),
                &[("Accept".to_owned(), ACCEPT_MANIFEST.to_owned())],
            )
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"hello world");
        assert_eq!(
            response.header("www-authenticate"),
            Some("Bearer realm=\"x\"")
        );
        let response = transport
            .get(&format!("http://{addr}/v2/owner/app/blobs/sha256:x"), &[])
            .unwrap();
        assert_eq!(response.status, 307);
        assert_eq!(response.header("Location"), Some("/elsewhere"));
        let seen = server.join().unwrap();
        assert!(seen[0].starts_with("GET /v2/owner/app/manifests/latest HTTP/1.1\r\n"));
        assert!(seen[0].contains(&format!("Host: {addr}\r\n")));
        assert!(seen[0].contains("Accept: application/vnd.oci.image.index.v1+json"));
    }

    #[test]
    fn redirect_resolution_forms() {
        let current = "https://ghcr.io/v2/owner/app/blobs/sha256:abc";
        assert_eq!(
            resolve_redirect(current, "https://storage.example.com/x?sig=1").unwrap(),
            "https://storage.example.com/x?sig=1"
        );
        assert_eq!(
            resolve_redirect(current, "//storage.example.com/x").unwrap(),
            "https://storage.example.com/x"
        );
        assert_eq!(
            resolve_redirect(current, "/v2/other").unwrap(),
            "https://ghcr.io/v2/other"
        );
        assert_eq!(
            resolve_redirect(current, "sha256:def").unwrap(),
            "https://ghcr.io/v2/owner/app/blobs/sha256:def"
        );
    }
}
