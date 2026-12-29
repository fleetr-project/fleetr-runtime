//! OCI image layout writer and reader. The writer packages one uncompressed
//! tar layer holding a single static binary (test workloads without a
//! registry, RULES.md #9); the reader ([`unpack_layout`]) verifies every
//! blob digest and unpacks a real multi-layer tar/tar+gzip image into a
//! rootfs directory.

use serde_json::json;
use sha2::{Digest, Sha256};
use std::io;
use std::path::Path;

pub const MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
pub const CONFIG_MEDIA_TYPE: &str = "application/vnd.oci.image.config.v1+json";
pub const LAYER_MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar";

/// `sha256:<hex>` of `data`.
pub fn digest(data: &[u8]) -> String {
    let hex: String = Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("sha256:{hex}")
}

/// A ustar archive holding one regular file `name` (at the root, mode 0755,
/// uid/gid/mtime 0, so the output is reproducible).
pub fn single_file_tar(name: &str, data: &[u8]) -> io::Result<Vec<u8>> {
    if name.is_empty() || name.len() >= 100 || name.contains('/') || name == "." || name == ".." {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("bad file name {name:?}: need a plain name shorter than 100 bytes"),
        ));
    }
    let mut h = [0u8; 512];
    let mut put = |off: usize, s: &[u8]| h[off..off + s.len()].copy_from_slice(s);
    put(0, name.as_bytes());
    put(100, b"0000755\0");
    put(108, b"0000000\0");
    put(116, b"0000000\0");
    put(124, format!("{:011o}\0", data.len()).as_bytes());
    put(136, b"00000000000\0");
    put(148, b"        "); // checksum is computed with this field as spaces
    put(156, b"0");
    put(257, b"ustar\0");
    put(263, b"00");
    let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let mut tar = h.to_vec();
    tar.extend_from_slice(data);
    tar.resize(tar.len().next_multiple_of(512) + 1024, 0); // padding + end marker
    Ok(tar)
}

/// OCI architecture name of the host.
fn arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

/// Writes an OCI image layout into `dir` (created if missing) whose single
/// layer holds `binary` as `/<name>`, with `args` as the image entrypoint.
/// Returns the manifest digest.
pub fn write_layout(dir: &Path, name: &str, binary: &[u8], args: &[String]) -> io::Result<String> {
    let layer = single_file_tar(name, binary)?;
    let layer_digest = digest(&layer);
    let config = serde_json::to_vec(&json!({
        "architecture": arch(),
        "os": "linux",
        "config": { "Entrypoint": args },
        "rootfs": { "type": "layers", "diff_ids": [layer_digest] },
    }))?;
    let config_digest = digest(&config);
    let manifest = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": MANIFEST_MEDIA_TYPE,
        "config": { "mediaType": CONFIG_MEDIA_TYPE, "digest": config_digest, "size": config.len() },
        "layers": [{ "mediaType": LAYER_MEDIA_TYPE, "digest": layer_digest, "size": layer.len() }],
    }))?;
    let manifest_digest = digest(&manifest);
    let index = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "manifests": [{ "mediaType": MANIFEST_MEDIA_TYPE, "digest": manifest_digest, "size": manifest.len() }],
    }))?;

    let blobs = dir.join("blobs/sha256");
    std::fs::create_dir_all(&blobs)?;
    for blob in [&layer, &config, &manifest] {
        let d = digest(blob);
        std::fs::write(blobs.join(&d["sha256:".len()..]), blob)?;
    }
    std::fs::write(dir.join("oci-layout"), br#"{"imageLayoutVersion":"1.0.0"}"#)?;
    std::fs::write(dir.join("index.json"), index)?;
    Ok(manifest_digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_matches_known_vector() {
        assert_eq!(
            digest(b"abc"),
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn tar_is_block_aligned_with_valid_checksum() {
        let tar = single_file_tar("w", b"hello").unwrap();
        assert_eq!(tar.len(), 512 + 512 + 1024);
        let mut h = tar[..512].to_vec();
        let stored = u32::from_str_radix(std::str::from_utf8(&h[148..154]).unwrap(), 8).unwrap();
        h[148..156].fill(b' ');
        assert_eq!(stored, h.iter().map(|&b| u32::from(b)).sum::<u32>());
        assert_eq!(&tar[124..135], b"00000000005");
        assert_eq!(&tar[512..517], b"hello");
        assert!(tar[517..].iter().all(|&b| b == 0));
    }

    #[test]
    fn tar_rejects_bad_names() {
        for bad in ["", "a/b", "..", &"x".repeat(100)] {
            assert!(single_file_tar(bad, b"").is_err(), "{bad:?}");
        }
    }
}

// ---- Reader: local layout -> unpacked rootfs (fleetr-runtime#21) ----

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

pub const INDEX_MEDIA_TYPE: &str = "application/vnd.oci.image.index.v1+json";
const DOCKER_MANIFEST_LIST_MEDIA_TYPE: &str =
    "application/vnd.docker.distribution.manifest.list.v2+json";
const DOCKER_MANIFEST_MEDIA_TYPE: &str = "application/vnd.docker.distribution.manifest.v2+json";
pub const LAYER_GZIP_MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
const DOCKER_LAYER_MEDIA_TYPE: &str = "application/vnd.docker.image.rootfs.diff.tar";
const DOCKER_LAYER_GZIP_MEDIA_TYPE: &str = "application/vnd.docker.image.rootfs.diff.tar.gzip";

/// The parts of the image config the runtime needs to start the container.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImageConfig {
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
    pub env: Vec<String>,
    pub working_dir: String,
}

/// Result of [`unpack_layout`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnpackedImage {
    pub rootfs: PathBuf,
    pub config: ImageConfig,
    /// Device nodes (char/block) and fifos in the layers, which are not
    /// created (creating them needs privileges and the runtime provides
    /// its own /dev): counted so callers can report the loss.
    pub skipped_special_files: usize,
    /// Entries whose declared uid/gid could not be applied (the unpacker
    /// lacked the privilege to chown to them): counted so a degraded
    /// unpack is never silently reported as a faithful one.
    pub dropped_ownership: usize,
    /// Extended attributes that were not applied: every `security.*`
    /// attribute (dropped by policy, see [`unpack_layout`]) plus any
    /// attribute the kernel refused for lack of privilege or filesystem
    /// support (e.g. `user.*` on a symlink, which Linux forbids).
    pub dropped_xattrs: usize,
}

fn invalid(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// Reads `blobs/sha256/<hex>` for `descriptor` and verifies size and digest
/// before returning the bytes. A mismatch is a hard error naming the blob.
fn read_blob(layout: &Path, descriptor: &serde_json::Value, what: &str) -> io::Result<Vec<u8>> {
    let expected = descriptor["digest"]
        .as_str()
        .ok_or_else(|| invalid(format!("{what} descriptor has no digest")))?;
    let hex = expected
        .strip_prefix("sha256:")
        .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| invalid(format!("{what} digest {expected:?} is not sha256:<hex>")))?;
    let path = layout.join("blobs/sha256").join(hex);
    let data = std::fs::read(&path)
        .map_err(|e| invalid(format!("cannot read {what} blob {expected}: {e}")))?;
    if let Some(size) = descriptor["size"].as_u64() {
        if size != data.len() as u64 {
            return Err(invalid(format!(
                "{what} blob {expected}: size {size} in descriptor, {} on disk",
                data.len()
            )));
        }
    }
    let actual = digest(&data);
    if actual != expected {
        return Err(invalid(format!(
            "{what} blob digest mismatch: descriptor says {expected}, content hashes to {actual}"
        )));
    }
    Ok(data)
}

fn parse_json(data: &[u8], what: &str) -> io::Result<serde_json::Value> {
    serde_json::from_slice(data).map_err(|e| invalid(format!("{what} is not valid JSON: {e}")))
}

fn string_list(value: &serde_json::Value) -> Vec<String> {
    value
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// Picks the descriptor for the host arch from an image index.
/// Descriptors without a platform (as [`write_layout`] writes) match any
/// host; an exact arch+linux platform wins over a platform-less one.
fn select_manifest(index: &serde_json::Value, what: &str) -> io::Result<serde_json::Value> {
    let manifests = index["manifests"]
        .as_array()
        .ok_or_else(|| invalid(format!("{what} has no manifests array")))?;
    let host = arch();
    let mut platformless = None;
    let mut available = Vec::new();
    for m in manifests {
        match m.get("platform") {
            None => platformless = platformless.or_else(|| Some(m.clone())),
            Some(p) => {
                let a = p["architecture"].as_str().unwrap_or("?");
                let os = p["os"].as_str().unwrap_or("linux");
                available.push(format!("{os}/{a}"));
                if a == host && os == "linux" {
                    return Ok(m.clone());
                }
            }
        }
    }
    platformless.ok_or_else(|| {
        invalid(format!(
            "no manifest for linux/{host} in {what} (available: {})",
            available.join(", ")
        ))
    })
}

/// Resolves the top-level index to a manifest, following nested image
/// indexes (an index descriptor inside an index is valid OCI and is what
/// multi-arch layout copies produce). Every level is digest-verified via
/// [`read_blob`] and selected by host arch; nesting is depth-bounded so
/// a cyclic or absurdly deep index errors instead of looping.
fn resolve_manifest(layout: &Path, index: &serde_json::Value) -> io::Result<serde_json::Value> {
    const MAX_INDEX_DEPTH: usize = 8;
    let mut descriptor = select_manifest(index, "index.json")?;
    for depth in 0..=MAX_INDEX_DEPTH {
        match descriptor["mediaType"].as_str() {
            // A missing mediaType is treated as a manifest (older
            // layouts omit it); anything else unknown is named, not
            // silently parsed as a manifest.
            None | Some(MANIFEST_MEDIA_TYPE) | Some(DOCKER_MANIFEST_MEDIA_TYPE) => {
                return parse_json(&read_blob(layout, &descriptor, "manifest")?, "manifest");
            }
            Some(INDEX_MEDIA_TYPE) | Some(DOCKER_MANIFEST_LIST_MEDIA_TYPE) => {
                if depth == MAX_INDEX_DEPTH {
                    return Err(invalid(format!(
                        "image index nested deeper than {MAX_INDEX_DEPTH} levels"
                    )));
                }
                let nested = parse_json(
                    &read_blob(layout, &descriptor, "nested index")?,
                    "nested index",
                )?;
                descriptor = select_manifest(&nested, "nested index")?;
            }
            Some(other) => {
                return Err(invalid(format!(
                    "unsupported descriptor media type {other:?} in image index \
                     (want a manifest or a nested index)"
                )));
            }
        }
    }
    unreachable!("the depth bound returns inside the loop")
}

/// Splits a tar entry path into components, rejecting anything that could
/// escape the rootfs: absolute paths and `..` components. `.` and empty
/// components (from `a//b` or a trailing slash) are dropped.
fn safe_components(raw: &[u8], what: &str) -> io::Result<Vec<PathBuf>> {
    if raw.first() == Some(&b'/') {
        return Err(invalid(format!(
            "{what} {:?} is absolute; layer paths must stay inside the rootfs",
            String::from_utf8_lossy(raw)
        )));
    }
    let mut out = Vec::new();
    for comp in raw.split(|&b| b == b'/') {
        match comp {
            b"" | b"." => {}
            b".." => {
                return Err(invalid(format!(
                    "{what} {:?} escapes the rootfs",
                    String::from_utf8_lossy(raw)
                )))
            }
            _ => out.push(PathBuf::from(OsStr::from_bytes(comp))),
        }
    }
    Ok(out)
}

/// Validates a symlink target. Absolute targets are preserved verbatim:
/// real images contain them (e.g. Debian ca-certificates links into
/// `/usr/share/...`), and once the container pivot_roots into the rootfs
/// they resolve inside it. The host-side danger is *following* such a
/// link during extraction, which the unpacker never does: writes through
/// a planted symlink dir are rejected, removal never follows links, and
/// deferred directory chmods verify the path is still a real directory.
/// Relative targets must resolve lexically inside the rootfs.
fn check_symlink_target(parent: &[PathBuf], raw: &[u8]) -> io::Result<PathBuf> {
    if raw.first() == Some(&b'/') {
        return Ok(PathBuf::from(OsStr::from_bytes(raw)));
    }
    // Lexical resolution: depth starts at the link's parent depth; `..`
    // may climb within the rootfs but never above it. A `..` after a
    // normal component is also rejected: that component could be a
    // symlink to a shallower directory, making the climb escape in
    // reality while looking safe lexically (a/b/link -> ../../y, then
    // c -> a/b/link/../../etc). Real images write such links in the
    // equivalent `../`-first form.
    let mut depth = parent.len() as i64;
    let mut seen_normal = false;
    for comp in raw.split(|&b| b == b'/') {
        match comp {
            b"" | b"." => {}
            b".." if seen_normal => {
                return Err(invalid(format!(
                    "symlink target {:?} has `..` after a path component; it could escape the rootfs through a symlinked component",
                    String::from_utf8_lossy(raw)
                )))
            }
            b".." => {
                depth -= 1;
                if depth < 0 {
                    return Err(invalid(format!(
                        "symlink target {:?} escapes the rootfs",
                        String::from_utf8_lossy(raw)
                    )));
                }
            }
            _ => {
                seen_normal = true;
                depth += 1;
            }
        }
    }
    Ok(PathBuf::from(OsStr::from_bytes(raw)))
}

/// Removes a file, symlink or directory tree without following symlinks.
fn remove_tree(path: &Path) -> io::Result<()> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if meta.is_dir() {
        // Make it writable first: a lower layer may have left it read-only.
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
        for entry in std::fs::read_dir(path)? {
            remove_tree(&entry?.path())?;
        }
        std::fs::remove_dir(path)
    } else {
        std::fs::remove_file(path)
    }
}

/// Creates `root/<components>` as directories, refusing to pass through a
/// symlink (a lower layer could plant one pointing outside) and replacing
/// non-directories. Existing directories are made owner-writable so upper
/// layers can write into read-only lower dirs; final modes are applied
/// after all layers by the caller.
fn create_parents(root: &Path, components: &[PathBuf]) -> io::Result<PathBuf> {
    let mut cur = root.to_path_buf();
    for comp in components {
        cur.push(comp);
        match std::fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(invalid(format!(
                    "layer path passes through symlink {}; refusing to write through it",
                    cur.display()
                )))
            }
            Ok(m) if m.is_dir() => {
                let mode = m.permissions().mode();
                if mode & 0o700 != 0o700 {
                    std::fs::set_permissions(&cur, std::fs::Permissions::from_mode(mode | 0o700))?;
                }
            }
            Ok(_) => {
                remove_tree(&cur)?;
                std::fs::create_dir(&cur)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => std::fs::create_dir(&cur)?,
            Err(e) => return Err(e),
        }
    }
    Ok(cur)
}

/// Resolves `root/<components>` only if every component already exists
/// as a real directory; returns `None` when any component is missing or
/// not a directory. Whiteouts use this: a whiteout hides a lower-layer
/// object, so it must never create its parent directories (a layer
/// holding only `a/b/.wh.c` would otherwise leave empty `a/b/` behind).
/// A symlinked component is still rejected, never followed. Existing
/// directories are made owner-writable so the removal can proceed.
fn existing_parent(root: &Path, components: &[PathBuf]) -> io::Result<Option<PathBuf>> {
    let mut cur = root.to_path_buf();
    for comp in components {
        cur.push(comp);
        match std::fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(invalid(format!(
                    "layer path passes through symlink {}; refusing to write through it",
                    cur.display()
                )))
            }
            Ok(m) if m.is_dir() => {
                let mode = m.permissions().mode();
                if mode & 0o700 != 0o700 {
                    std::fs::set_permissions(&cur, std::fs::Permissions::from_mode(mode | 0o700))?;
                }
            }
            Ok(_) => return Ok(None),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        }
    }
    Ok(Some(cur))
}

/// A pax GNU sparse file (`GNU.sparse.*` keys, what
/// `tar --format=posix --sparse` emits): the header name is a dummy
/// (`./GNUSparseFile.<pid>/<name>`), the real path and logical size are
/// in the pax keys, and the sparse map is prepended to the entry data.
struct SparseFile {
    name: Vec<u8>,
    realsize: u64,
}

/// The pax-carried metadata of one entry beyond the ustar header: an
/// optional GNU sparse description, the `SCHILY.xattr.*` extended
/// attributes, and `uid`/`gid` overrides of the header fields.
#[derive(Default)]
struct EntryPax {
    sparse: Option<SparseFile>,
    xattrs: Vec<(Vec<u8>, Vec<u8>)>,
    uid: Option<u64>,
    gid: Option<u64>,
}

/// Collects the pax keys of an entry this unpacker acts on. The sparse
/// part is `None` when the entry is not sparse; a sparse entry that is
/// not version 1.0, or is missing a required key, or carries a sparse
/// key this unpacker does not understand, is refused loudly instead of
/// being unpacked as a plain file at the dummy path with corrupt
/// content. A malformed `SCHILY.xattr.*` name or `uid`/`gid` value is
/// likewise an unpack error, never a panic or a silent drop.
fn entry_pax(entry: &mut tar::Entry<'_, impl Read>) -> io::Result<EntryPax> {
    let mut out = EntryPax::default();
    let Some(pax) = entry.pax_extensions()? else {
        return Ok(out);
    };
    let mut major = None;
    let mut minor = None;
    let mut name = None;
    let mut realsize = None;
    let mut sparse = false;
    for ext in pax {
        let ext = ext?;
        let key = ext.key_bytes();
        if let Some(name) = key.strip_prefix(b"SCHILY.xattr.") {
            validate_xattr_name(name)?;
            out.xattrs.push((name.to_vec(), ext.value_bytes().to_vec()));
            continue;
        }
        if key == b"uid" || key == b"gid" {
            let value = parse_sparse_number(ext.value_bytes()).ok_or_else(|| {
                invalid(format!(
                    "pax {} {:?} is not a decimal id; refusing to unpack it",
                    String::from_utf8_lossy(key),
                    String::from_utf8_lossy(ext.value_bytes())
                ))
            })?;
            if key == b"uid" {
                out.uid = Some(value);
            } else {
                out.gid = Some(value);
            }
            continue;
        }
        if !key.starts_with(b"GNU.sparse.") {
            continue;
        }
        sparse = true;
        let value = ext.value_bytes();
        match key {
            b"GNU.sparse.major" => major = Some(value.to_vec()),
            b"GNU.sparse.minor" => minor = Some(value.to_vec()),
            b"GNU.sparse.name" => name = Some(value.to_vec()),
            b"GNU.sparse.realsize" => realsize = Some(value.to_vec()),
            other => {
                return Err(invalid(format!(
                    "pax GNU sparse file carries unsupported key {:?}; \
                     refusing to unpack it as a plain file",
                    String::from_utf8_lossy(other)
                )))
            }
        }
    }
    if !sparse {
        return Ok(out);
    }
    let shown = name
        .as_deref()
        .map(|n| String::from_utf8_lossy(n).into_owned())
        .unwrap_or_else(|| String::from_utf8_lossy(&entry.path_bytes()).into_owned());
    if major.as_deref() != Some(b"1".as_slice()) || minor.as_deref() != Some(b"0".as_slice()) {
        return Err(invalid(format!(
            "pax GNU sparse file {shown:?} is version {}.{}, not 1.0; \
             refusing to unpack it as a plain file",
            major
                .as_deref()
                .map(String::from_utf8_lossy)
                .unwrap_or_default(),
            minor
                .as_deref()
                .map(String::from_utf8_lossy)
                .unwrap_or_default()
        )));
    }
    let name = name.ok_or_else(|| {
        invalid(format!(
            "pax GNU sparse file {shown:?} has no GNU.sparse.name; refusing to unpack it"
        ))
    })?;
    let realsize = realsize
        .as_deref()
        .and_then(parse_sparse_number)
        .ok_or_else(|| {
            invalid(format!(
                "pax GNU sparse file {shown:?} has no valid GNU.sparse.realsize; \
                 refusing to unpack it"
            ))
        })?;
    out.sparse = Some(SparseFile { name, realsize });
    Ok(out)
}

/// An xattr name as Linux spells it: `<namespace>.<name>`, both parts
/// non-empty, the namespace lowercase ASCII, and no NUL anywhere (the
/// name crosses to the kernel as a C string). Anything else in a pax
/// header is malformed input, refused before it reaches a syscall.
fn validate_xattr_name(name: &[u8]) -> io::Result<()> {
    let ok = match name.iter().position(|&b| b == b'.') {
        Some(dot) => {
            dot > 0
                && dot + 1 < name.len()
                && name[..dot].iter().all(|b| b.is_ascii_lowercase())
                && !name.contains(&0)
        }
        None => false,
    };
    if ok {
        Ok(())
    } else {
        Err(invalid(format!(
            "pax SCHILY.xattr name {:?} is not a valid <namespace>.<name>; \
             refusing to unpack it",
            String::from_utf8_lossy(name)
        )))
    }
}

/// Strict decimal for sparse map numbers and `GNU.sparse.realsize`:
/// digits only, no sign, spaces, or overflow.
fn parse_sparse_number(raw: &[u8]) -> Option<u64> {
    if raw.is_empty() || !raw.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(raw).ok()?.parse().ok()
}

/// Parses the sparse map prepended to a GNU.sparse 1.0 entry's data and
/// returns the stored fragments as `(logical offset, stored bytes)`.
///
/// GNU tar writes the map as a fragment count on its own line, then an
/// offset line and a size line per fragment (the last fragment is the
/// zero-size terminator at the real size), a NUL byte, and zero padding
/// up to a 512-byte boundary; the stored chunks follow. The comma form
/// (`offset,size` lines terminated by an empty line, chunks immediately
/// after) is accepted too. Either way the stored data must be exactly
/// the chunks the map describes: out-of-order, overlapping, or
/// out-of-range fragments and truncated or extra data are refused,
/// never silently unpacked.
fn sparse_fragments<'a>(
    data: &'a [u8],
    realsize: u64,
    shown: &str,
) -> io::Result<Vec<(u64, &'a [u8])>> {
    let bad = |why: &str| {
        invalid(format!(
            "pax GNU sparse file {shown:?} has a malformed sparse map ({why}); \
             refusing to unpack it"
        ))
    };
    // One map line: bytes up to the next newline, and the offset after it.
    let line = |pos: usize| -> io::Result<(&[u8], usize)> {
        let rest = data.get(pos..).ok_or_else(|| bad("truncated map"))?;
        let nl = rest
            .iter()
            .position(|&b| b == b'\n')
            .ok_or_else(|| bad("truncated map"))?;
        Ok((&rest[..nl], pos + nl + 1))
    };
    let number = |raw: &[u8]| parse_sparse_number(raw).ok_or_else(|| bad("bad number"));

    let (first, mut pos) = line(0)?;
    let mut map: Vec<(u64, u64)> = Vec::new();
    // Where the stored chunks may start: right after the map, and (GNU
    // tar form only) after zero padding to a 512-byte boundary.
    let mut chunk_starts = Vec::new();
    if first.contains(&b',') {
        let mut raw = first;
        loop {
            if raw.is_empty() {
                break;
            }
            let comma = raw
                .iter()
                .position(|&b| b == b',')
                .ok_or_else(|| bad("fragment is not offset,size"))?;
            map.push((number(&raw[..comma])?, number(&raw[comma + 1..])?));
            let (next, next_pos) = line(pos)?;
            raw = next;
            pos = next_pos;
        }
        chunk_starts.push(pos);
    } else {
        let count = number(first)?;
        // Each fragment needs at least "0\n0\n" of map, so a count the
        // data cannot hold is malformed before any allocation for it.
        if count > (data.len() / 4 + 1) as u64 {
            return Err(bad("fragment count exceeds the entry data"));
        }
        for _ in 0..count {
            let (offset, next) = line(pos)?;
            let offset = number(offset)?;
            let (size, next) = line(next)?;
            map.push((offset, number(size)?));
            pos = next;
        }
        chunk_starts.push(pos);
        let padded = pos.next_multiple_of(512);
        if padded != pos {
            chunk_starts.push(padded);
        }
    }

    let mut stored: u64 = 0;
    let mut prev_end: u64 = 0;
    for (i, &(offset, size)) in map.iter().enumerate() {
        if offset < prev_end {
            return Err(bad("fragments out of order or overlapping"));
        }
        if size == 0 && i + 1 != map.len() {
            return Err(bad("zero-size fragment is not the last fragment"));
        }
        let end = offset
            .checked_add(size)
            .ok_or_else(|| bad("fragment end overflows"))?;
        if end > realsize {
            return Err(bad("fragment extends past GNU.sparse.realsize"));
        }
        prev_end = end;
        stored = stored
            .checked_add(size)
            .ok_or_else(|| bad("stored size overflows"))?;
    }

    let start = chunk_starts
        .into_iter()
        .find(|&start| {
            // The padded form is only the padded form if the padding
            // (the NUL terminator and the zeros after it) is all zero.
            data.get(pos..start)
                .is_some_and(|pad| pad.iter().all(|&b| b == 0))
                && (data.len() - start) as u64 == stored
        })
        .ok_or_else(|| bad("stored data is truncated or has extra bytes"))?;
    let mut fragments = Vec::with_capacity(map.len());
    let mut at = start;
    for &(offset, size) in &map {
        let size = size as usize;
        fragments.push((offset, &data[at..at + size]));
        at += size;
    }
    Ok(fragments)
}

/// Whether `e` is the kernel refusing metadata for lack of privilege
/// or filesystem support, as opposed to a real failure.
fn is_privilege_refusal(e: &io::Error) -> bool {
    // EPERM=1, EACCES=13, ENOTSUP/EOPNOTSUPP=95 on Linux; spelled out
    // so this module needs no libc on non-Linux targets.
    matches!(e.raw_os_error(), Some(1 | 13 | 95))
}

/// `lchown(2)`: change ownership without following symlinks.
#[cfg(target_os = "linux")]
fn lchown(path: &Path, uid: u64, gid: u64) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let cpath = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| invalid(format!("path {} contains a NUL byte", path.display())))?;
    let uid =
        libc::uid_t::try_from(uid).map_err(|_| invalid(format!("uid {uid} does not fit uid_t")))?;
    let gid =
        libc::gid_t::try_from(gid).map_err(|_| invalid(format!("gid {gid} does not fit gid_t")))?;
    // SAFETY: cpath is a NUL-terminated C string that outlives the call.
    if unsafe { libc::lchown(cpath.as_ptr(), uid, gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Non-Linux dev targets have no libc dependency (fleetr-runtime#13);
/// ownership is left as the unpacker's own and counted as dropped
/// through the same EPERM path as a privilege refusal.
#[cfg(not(target_os = "linux"))]
fn lchown(_path: &Path, _uid: u64, _gid: u64) -> io::Result<()> {
    Err(io::Error::from_raw_os_error(1)) // EPERM
}

/// `lsetxattr(2)`: set an extended attribute without following symlinks.
#[cfg(target_os = "linux")]
fn lsetxattr(path: &Path, name: &[u8], value: &[u8]) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let cpath = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| invalid(format!("path {} contains a NUL byte", path.display())))?;
    // validate_xattr_name has already rejected NUL in the name.
    let cname = std::ffi::CString::new(name)
        .map_err(|_| invalid("xattr name contains a NUL byte".into()))?;
    // SAFETY: cpath/cname are NUL-terminated C strings and value points
    // to value.len() readable bytes; all outlive the call.
    let rc = unsafe {
        libc::lsetxattr(
            cpath.as_ptr(),
            cname.as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// See the non-Linux `lchown`: xattrs degrade to a dropped count.
#[cfg(not(target_os = "linux"))]
fn lsetxattr(_path: &Path, _name: &[u8], _value: &[u8]) -> io::Result<()> {
    Err(io::Error::from_raw_os_error(95)) // ENOTSUP
}

/// Metadata of one directory entry, applied after all layers.
struct DirMeta {
    mode: u32,
    uid: u64,
    gid: u64,
    xattrs: Vec<(Vec<u8>, Vec<u8>)>,
}

struct Unpacker {
    root: PathBuf,
    /// Directory metadata to apply after all layers (deepest last wins
    /// per path), deferred so a read-only or foreign-owned dir does not
    /// block later entries unpacking into it, and so children written
    /// by later layers cannot disturb it.
    dir_meta: BTreeMap<PathBuf, DirMeta>,
    skipped_special_files: usize,
    dropped_ownership: usize,
    dropped_xattrs: usize,
}

impl Unpacker {
    /// Drops deferred metadata for `path` and everything under it.
    /// Called when a whiteout or a replacement removes a directory a
    /// lower layer gave explicit metadata, so the stale metadata is not
    /// applied to whatever (if anything) takes its place.
    fn forget_dir_meta(&mut self, path: &Path) {
        self.dir_meta.retain(|dir, _| !dir.starts_with(path));
    }

    /// Applies an entry's declared uid/gid and xattrs to `path`
    /// without following symlinks (`lchown`/`lsetxattr` semantics).
    ///
    /// Policy: `security.*` attributes are never applied — file
    /// capabilities, SELinux labels and friends are privilege/label
    /// planting, the same concern that strips setuid/setgid — and are
    /// counted in `dropped_xattrs`. Ownership or an attribute the
    /// kernel refuses for lack of privilege or filesystem support
    /// (EPERM/EACCES/ENOTSUP: a non-root unpacker chowning to a foreign
    /// uid, `user.*` on a symlink, a filesystem without xattrs)
    /// degrades instead of failing the whole unpack, matching how
    /// special files are skipped, and is counted the same way; every
    /// other error fails the unpack.
    fn apply_ownership_xattrs(
        &mut self,
        path: &Path,
        uid: u64,
        gid: u64,
        xattrs: &[(Vec<u8>, Vec<u8>)],
    ) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::symlink_metadata(path)?;
        if u64::from(meta.uid()) != uid || u64::from(meta.gid()) != gid {
            match lchown(path, uid, gid) {
                Ok(()) => {}
                Err(e) if is_privilege_refusal(&e) => self.dropped_ownership += 1,
                Err(e) => return Err(e),
            }
        }
        for (name, value) in xattrs {
            if name.starts_with(b"security.") {
                self.dropped_xattrs += 1;
                continue;
            }
            match lsetxattr(path, name, value) {
                Ok(()) => {}
                Err(e) if is_privilege_refusal(&e) => self.dropped_xattrs += 1,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn apply_whiteout(&mut self, parent: &[PathBuf], name: &[u8]) -> io::Result<bool> {
        if name == b".wh..wh..opq" {
            // Opaque dir: hide everything lower layers put in the parent.
            // No existing parent directory means nothing to hide: no-op,
            // and the whiteout must not create the directories.
            let Some(dir) = existing_parent(&self.root, parent)? else {
                return Ok(true);
            };
            for entry in std::fs::read_dir(&dir)? {
                let path = entry?.path();
                self.forget_dir_meta(&path);
                remove_tree(&path)?;
            }
            return Ok(true);
        }
        if let Some(victim) = name.strip_prefix(b".wh.") {
            if victim.is_empty() || victim == b"." || victim == b".." || victim.contains(&b'/') {
                return Err(invalid(format!(
                    "bad whiteout name {:?}",
                    String::from_utf8_lossy(name)
                )));
            }
            let Some(dir) = existing_parent(&self.root, parent)? else {
                return Ok(true); // victim's parent does not exist: no-op
            };
            let path = dir.join(OsStr::from_bytes(victim));
            self.forget_dir_meta(&path);
            remove_tree(&path)?;
            return Ok(true);
        }
        Ok(false)
    }

    fn unpack_layer(&mut self, data: &[u8], gzip: bool) -> io::Result<()> {
        // MultiGzDecoder, not GzDecoder: concatenated members are valid
        // gzip, and a single-member decoder would silently truncate the
        // layer after the first member. The layer blob is already fully
        // in memory, so decompressing it whole costs no new bound.
        let data: Vec<u8> = if gzip {
            let mut out = Vec::new();
            flate2::read::MultiGzDecoder::new(data).read_to_end(&mut out)?;
            out
        } else {
            data.to_vec()
        };
        // A multi-member gzip layer is also several tar archives back to
        // back, each with its own end-of-archive marker, and one
        // Archive stops at the first marker. Keep opening archives at
        // the cursor until only zero padding (or nothing) remains, so
        // entries after a marker are unpacked, not silently dropped.
        let mut cursor = io::Cursor::new(data);
        while cursor.position() < cursor.get_ref().len() as u64
            && cursor.get_ref()[cursor.position() as usize..]
                .iter()
                .any(|&b| b != 0)
        {
            let mut archive = tar::Archive::new(&mut cursor);
            for entry in archive.entries()? {
                let mut entry = entry?;
                let header = entry.header().clone();
                // entry.*_bytes(), not header.*_bytes(): only the entry
                // accessors apply pax/GNU long-name records, which real
                // layers use for paths over 100 bytes.
                let pax = entry_pax(&mut entry)?;
                let sparse = &pax.sparse;
                let raw_path = match sparse {
                    // The real path, not the dummy header name; it goes
                    // through the same safe_components check below.
                    Some(sparse) => sparse.name.clone(),
                    None => entry.path_bytes().into_owned(),
                };
                let components = safe_components(&raw_path, "layer entry")?;
                if components.is_empty() {
                    continue; // the root dir itself
                }
                let (name, parent) = components.split_last().unwrap();
                if self.apply_whiteout(parent, name.as_os_str().as_bytes())? {
                    continue;
                }
                // Modes are preserved except setuid/setgid, which are stripped:
                // an image must not plant a setuid binary in the rootfs.
                // Ownership and xattrs are applied by
                // `apply_ownership_xattrs` (which drops `security.*`,
                // including file capabilities, by the same reasoning).
                let mode = header.mode().unwrap_or(0o644) & 0o7777 & !0o6000;
                let uid = pax.uid.or_else(|| header.uid().ok()).unwrap_or(0);
                let gid = pax.gid.or_else(|| header.gid().ok()).unwrap_or(0);
                let kind = header.entry_type();
                if sparse.is_some()
                    && !kind.is_file()
                    && kind != tar::EntryType::Continuous
                    && kind != tar::EntryType::GNUSparse
                {
                    return Err(invalid(format!(
                        "pax GNU sparse file {:?} has non-file entry type {:?}; \
                         refusing to unpack it",
                        String::from_utf8_lossy(&raw_path),
                        kind
                    )));
                }
                if kind.is_dir() {
                    // Only the parents go through create_parents: replacing
                    // the final component is not writing through it, so a
                    // dir entry may replace a symlink (or a regular file)
                    // a lower layer left there — type changes between
                    // layers are normal image evolution. The symlink is
                    // removed, never followed. An existing real directory
                    // merges, as before.
                    let parent_dir = create_parents(&self.root, parent)?;
                    let dir = parent_dir.join(name);
                    match std::fs::symlink_metadata(&dir) {
                        Ok(m) if m.is_dir() => {
                            let existing = m.permissions().mode();
                            if existing & 0o700 != 0o700 {
                                std::fs::set_permissions(
                                    &dir,
                                    std::fs::Permissions::from_mode(existing | 0o700),
                                )?;
                            }
                        }
                        Ok(_) => {
                            self.forget_dir_meta(&dir);
                            remove_tree(&dir)?;
                            std::fs::create_dir(&dir)?;
                        }
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {
                            std::fs::create_dir(&dir)?;
                        }
                        Err(e) => return Err(e),
                    }
                    self.dir_meta.insert(
                        dir,
                        DirMeta {
                            mode,
                            uid,
                            gid,
                            xattrs: pax.xattrs.clone(),
                        },
                    );
                } else if kind.is_file()
                    || kind == tar::EntryType::Continuous
                    || kind == tar::EntryType::GNUSparse
                {
                    // The tar reader expands GNU sparse entries on read, so
                    // io::copy below lands the full logical content
                    // (holes as zeros).
                    let dir = create_parents(&self.root, parent)?;
                    let path = dir.join(name);
                    self.forget_dir_meta(&path);
                    remove_tree(&path)?;
                    if let Some(sparse) = &sparse {
                        // Validate the whole map against the stored data
                        // before creating anything, so a malformed sparse
                        // file leaves no partial output. The stored data
                        // is bounded by the layer already in memory.
                        let mut stored = Vec::new();
                        entry.read_to_end(&mut stored)?;
                        let shown = String::from_utf8_lossy(&raw_path).into_owned();
                        let fragments = sparse_fragments(&stored, sparse.realsize, &shown)?;
                        let mut file = std::fs::File::create(&path)?;
                        // Size first, then write the stored chunks at
                        // their offsets: the holes read back as zeros
                        // without writing them (a huge realsize stays a
                        // sparse file on disk, not a disk-filling one).
                        file.set_len(sparse.realsize)?;
                        use std::io::{Seek, SeekFrom, Write};
                        for (offset, chunk) in fragments {
                            if !chunk.is_empty() {
                                file.seek(SeekFrom::Start(offset))?;
                                file.write_all(chunk)?;
                            }
                        }
                    } else {
                        let mut file = std::fs::File::create(&path)?;
                        io::copy(&mut entry, &mut file)?;
                    }
                    self.apply_ownership_xattrs(&path, uid, gid, &pax.xattrs)?;
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?;
                } else if kind == tar::EntryType::Symlink {
                    let raw_target = entry
                        .link_name_bytes()
                        .ok_or_else(|| invalid("symlink entry without a target".into()))?
                        .into_owned();
                    let target = check_symlink_target(parent, &raw_target)?;
                    let dir = create_parents(&self.root, parent)?;
                    let path = dir.join(name);
                    self.forget_dir_meta(&path);
                    remove_tree(&path)?;
                    std::os::unix::fs::symlink(&target, &path)?;
                    self.apply_ownership_xattrs(&path, uid, gid, &pax.xattrs)?;
                } else if kind == tar::EntryType::Link {
                    let raw_target = entry
                        .link_name_bytes()
                        .ok_or_else(|| invalid("hardlink entry without a target".into()))?
                        .into_owned();
                    // Hardlink names are rootfs-relative.
                    let target_components = safe_components(&raw_target, "hardlink target")?;
                    if target_components.is_empty() {
                        return Err(invalid("hardlink target is empty".into()));
                    }
                    let (tname, tparent) = target_components.split_last().unwrap();
                    // The source must be a plain file inside the rootfs, not
                    // reached through a symlink.
                    let mut src = self.root.clone();
                    for comp in tparent {
                        src.push(comp);
                        if std::fs::symlink_metadata(&src)?.file_type().is_symlink() {
                            return Err(invalid(format!(
                                "hardlink target {:?} passes through a symlink",
                                String::from_utf8_lossy(&raw_target)
                            )));
                        }
                    }
                    src.push(tname);
                    let meta = std::fs::symlink_metadata(&src)?;
                    if !meta.is_file() {
                        return Err(invalid(format!(
                            "hardlink target {:?} is not a regular file in the rootfs",
                            String::from_utf8_lossy(&raw_target)
                        )));
                    }
                    let dir = create_parents(&self.root, parent)?;
                    let path = dir.join(name);
                    self.forget_dir_meta(&path);
                    remove_tree(&path)?;
                    std::fs::hard_link(&src, &path)?;
                    // A hardlink shares the source's inode, so its own
                    // declared ownership/xattrs cannot be applied
                    // without mutating the source entry too; the inode
                    // keeps the source's metadata and any difference is
                    // counted as dropped.
                    use std::os::unix::fs::MetadataExt;
                    if u64::from(meta.uid()) != uid || u64::from(meta.gid()) != gid {
                        self.dropped_ownership += 1;
                    }
                    self.dropped_xattrs += pax.xattrs.len();
                } else if matches!(
                    kind,
                    tar::EntryType::Char | tar::EntryType::Block | tar::EntryType::Fifo
                ) {
                    self.skipped_special_files += 1;
                } else if kind == tar::EntryType::XGlobalHeader {
                    // Pax global header: archive metadata, no filesystem
                    // object. (Local pax and GNU long-name records are
                    // consumed by the tar reader and never yielded.)
                } else {
                    // Anything else may carry a filesystem object this
                    // unpacker does not understand. Dropping it silently
                    // would hand the caller an incomplete rootfs that
                    // looks like a successful unpack, so fail loudly.
                    return Err(invalid(format!(
                        "unsupported tar entry type {:?} ({:#04x}) for {:?}; \
                     refusing to drop it silently",
                        kind,
                        kind.as_byte(),
                        String::from_utf8_lossy(&raw_path)
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Reads the OCI image layout in `layout_dir`, verifies every blob digest,
/// and unpacks its layers (tar or tar+gzip, in order, whiteouts applied)
/// into `rootfs_dir` (created if missing; expected to be fresh). Returns
/// the rootfs path and the image config's Entrypoint/Cmd/Env/WorkingDir.
///
/// Ownership (tar header uid/gid, pax `uid`/`gid` overriding) and
/// `SCHILY.xattr.*` extended attributes are applied to files,
/// directories and symlinks without following symlinks, except
/// `security.*` attributes (including `security.capability`), which
/// are dropped by policy like setuid/setgid bits. Metadata the kernel
/// refuses for lack of privilege or filesystem support degrades to a
/// count in the result instead of failing the unpack; see
/// [`UnpackedImage::dropped_ownership`] and
/// [`UnpackedImage::dropped_xattrs`].
///
/// Extraction is path-traversal-proof: absolute or `..` entry paths,
/// relative symlink targets and hardlink targets escaping the rootfs,
/// and writes through a planted symlink are all rejected, so a hostile
/// layer cannot write outside `rootfs_dir`. Absolute symlink targets are
/// preserved verbatim (they resolve inside the rootfs after pivot_root)
/// and are never followed during extraction.
pub fn unpack_layout(layout_dir: &Path, rootfs_dir: &Path) -> io::Result<UnpackedImage> {
    let index = parse_json(&std::fs::read(layout_dir.join("index.json"))?, "index.json")?;
    let manifest = resolve_manifest(layout_dir, &index)?;
    let config = parse_json(
        &read_blob(layout_dir, &manifest["config"], "config")?,
        "config",
    )?;
    let cfg = &config["config"];
    let image_config = ImageConfig {
        entrypoint: string_list(&cfg["Entrypoint"]),
        cmd: string_list(&cfg["Cmd"]),
        env: string_list(&cfg["Env"]),
        working_dir: cfg["WorkingDir"].as_str().unwrap_or_default().to_owned(),
    };
    let layers = manifest["layers"]
        .as_array()
        .ok_or_else(|| invalid("manifest has no layers array".into()))?
        .clone();

    if std::fs::symlink_metadata(rootfs_dir)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(invalid(format!(
            "rootfs target {} is a symlink",
            rootfs_dir.display()
        )));
    }
    std::fs::create_dir_all(rootfs_dir)?;
    let root = std::fs::canonicalize(rootfs_dir)?;
    let mut unpacker = Unpacker {
        root: root.clone(),
        dir_meta: BTreeMap::new(),
        skipped_special_files: 0,
        dropped_ownership: 0,
        dropped_xattrs: 0,
    };
    for layer in &layers {
        let media = layer["mediaType"].as_str().unwrap_or_default();
        let gzip = match media {
            LAYER_MEDIA_TYPE | DOCKER_LAYER_MEDIA_TYPE => false,
            LAYER_GZIP_MEDIA_TYPE | DOCKER_LAYER_GZIP_MEDIA_TYPE => true,
            other => {
                return Err(invalid(format!(
                    "unsupported layer media type {other:?} (want tar or tar+gzip)"
                )))
            }
        };
        let data = read_blob(layout_dir, layer, "layer")?;
        unpacker.unpack_layer(&data, gzip)?;
    }
    // Deferred directory metadata, deepest first so a read-only parent
    // does not block applying metadata to its children.
    let mut dirs: Vec<_> = std::mem::take(&mut unpacker.dir_meta).into_iter().collect();
    dirs.sort_by_key(|(p, _)| std::cmp::Reverse(p.components().count()));
    for (dir, meta) in dirs {
        // A later layer may have removed or replaced the directory
        // (whiteout, file, symlink). Only touch a path that is still a
        // real directory: set_permissions follows symlinks, so chmodding
        // a planted `d -> /etc/...` would hit a host file.
        match std::fs::symlink_metadata(&dir) {
            Ok(m) if m.is_dir() => {
                unpacker.apply_ownership_xattrs(&dir, meta.uid, meta.gid, &meta.xattrs)?;
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(meta.mode))?;
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(UnpackedImage {
        rootfs: root,
        config: image_config,
        skipped_special_files: unpacker.skipped_special_files,
        dropped_ownership: unpacker.dropped_ownership,
        dropped_xattrs: unpacker.dropped_xattrs,
    })
}

#[cfg(test)]
mod reader_tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::MetadataExt;

    /// One raw ustar entry; hand-rolled so tests can build hostile entries
    /// (`../escape`, absolute symlink targets) a tar builder would refuse.
    struct Entry {
        name: &'static str,
        mode: u32,
        kind: u8,
        link: &'static str,
        data: &'static [u8],
    }
    fn file(name: &'static str, mode: u32, data: &'static [u8]) -> Entry {
        Entry {
            name,
            mode,
            kind: b'0',
            link: "",
            data,
        }
    }
    fn tar(entries: &[Entry]) -> Vec<u8> {
        let mut out = Vec::new();
        for e in entries {
            let mut h = [0u8; 512];
            let mut put = |off: usize, s: &[u8]| h[off..off + s.len()].copy_from_slice(s);
            put(0, e.name.as_bytes());
            put(100, format!("{:07o}\0", e.mode).as_bytes());
            put(108, b"0000000\0");
            put(116, b"0000000\0");
            put(124, format!("{:011o}\0", e.data.len()).as_bytes());
            put(136, b"00000000000\0");
            put(148, b"        ");
            put(156, &[e.kind]);
            put(157, e.link.as_bytes());
            put(257, b"ustar\0");
            put(263, b"00");
            if e.kind == b'3' || e.kind == b'4' {
                put(329, b"0000001\0"); // devmajor
                put(337, b"0000003\0"); // devminor
            }
            let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
            h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
            out.extend_from_slice(&h);
            out.extend_from_slice(e.data);
            out.resize(out.len().next_multiple_of(512), 0);
        }
        out.resize(out.len() + 1024, 0);
        out
    }
    fn gz(data: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    /// Builds a layout dir from (media_type, blob) layers and a config
    /// `config` object; returns the layout dir.
    fn layout(base: &Path, layers: &[(&str, Vec<u8>)], config: serde_json::Value) -> PathBuf {
        let dir = base.join("layout");
        let blobs = dir.join("blobs/sha256");
        std::fs::create_dir_all(&blobs).unwrap();
        let put = |blob: &[u8]| {
            let d = digest(blob);
            std::fs::write(blobs.join(&d[7..]), blob).unwrap();
            d
        };
        let config_blob = serde_json::to_vec(&json!({
            "architecture": arch(), "os": "linux", "config": config,
            "rootfs": {"type": "layers", "diff_ids": []},
        }))
        .unwrap();
        let config_digest = put(&config_blob);
        let layer_descs: Vec<_> = layers
            .iter()
            .map(|(media, blob)| {
                json!({"mediaType": media, "digest": put(blob), "size": blob.len()})
            })
            .collect();
        let manifest = serde_json::to_vec(&json!({
            "schemaVersion": 2, "mediaType": MANIFEST_MEDIA_TYPE,
            "config": {"mediaType": CONFIG_MEDIA_TYPE, "digest": config_digest,
                       "size": config_blob.len()},
            "layers": layer_descs,
        }))
        .unwrap();
        let manifest_digest = put(&manifest);
        let index = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "manifests": [{"mediaType": MANIFEST_MEDIA_TYPE,
                           "digest": manifest_digest, "size": manifest.len(),
                           "platform": {"architecture": arch(), "os": "linux"}}],
        }))
        .unwrap();
        std::fs::write(dir.join("oci-layout"), br#"{"imageLayoutVersion":"1.0.0"}"#).unwrap();
        std::fs::write(dir.join("index.json"), index).unwrap();
        dir
    }

    fn temp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "fleetr-oci-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn unpacks_two_gzip_layers_with_whiteouts_symlink_hardlink_and_config() {
        let base = temp("two-layers");
        let layer1 = gz(&tar(&[
            Entry {
                name: "etc/",
                mode: 0o755,
                kind: b'5',
                link: "",
                data: b"",
            },
            file("etc/config", 0o644, b"v1"),
            file("delete-me", 0o644, b"gone"),
            file("dir/keep", 0o644, b"lower"),
            file("dir/stay", 0o644, b"lower"),
            Entry {
                name: "config-link",
                mode: 0o777,
                kind: b'2',
                link: "etc/config",
                data: b"",
            },
        ]));
        let layer2 = gz(&tar(&[
            file("etc/config", 0o640, b"v2"),
            file(".wh.delete-me", 0o644, b""),
            file("dir/.wh..wh..opq", 0o644, b""),
            file("dir/new", 0o644, b"upper"),
            file("usr/bin/suid", 0o4755, b"bin"),
            Entry {
                name: "etc/config-hard",
                mode: 0o644,
                kind: b'1',
                link: "etc/config",
                data: b"",
            },
            Entry {
                name: "dev/null",
                mode: 0o666,
                kind: b'3',
                link: "",
                data: b"",
            },
        ]));
        let dir = layout(
            &base,
            &[
                (LAYER_GZIP_MEDIA_TYPE, layer1),
                (LAYER_GZIP_MEDIA_TYPE, layer2),
            ],
            json!({"Entrypoint": ["/usr/bin/suid"], "Cmd": ["--serve"],
                   "Env": ["PATH=/usr/bin", "A=1"], "WorkingDir": "/srv"}),
        );
        let out = unpack_layout(&dir, &base.join("rootfs")).unwrap();
        let root = &out.rootfs;
        assert_eq!(std::fs::read(root.join("etc/config")).unwrap(), b"v2");
        assert!(!root.join("delete-me").exists(), "whiteout must delete");
        assert!(!root.join("dir/keep").exists(), "opaque dir hides lower");
        assert!(!root.join("dir/stay").exists(), "opaque dir hides lower");
        assert_eq!(std::fs::read(root.join("dir/new")).unwrap(), b"upper");
        assert_eq!(
            std::fs::read_link(root.join("config-link")).unwrap(),
            Path::new("etc/config")
        );
        assert_eq!(
            std::fs::metadata(root.join("etc/config")).unwrap().ino(),
            std::fs::metadata(root.join("etc/config-hard"))
                .unwrap()
                .ino(),
            "hardlink shares the inode"
        );
        let mode = std::fs::metadata(root.join("usr/bin/suid"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o755, "setuid bit must be stripped");
        assert_eq!(out.skipped_special_files, 1, "device node counted");
        assert!(!root.join("dev/null").exists());
        assert_eq!(out.config.entrypoint, ["/usr/bin/suid"]);
        assert_eq!(out.config.cmd, ["--serve"]);
        assert_eq!(out.config.env, ["PATH=/usr/bin", "A=1"]);
        assert_eq!(out.config.working_dir, "/srv");
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// One raw entry with declared ownership and pax records, for the
    /// ownership/xattr tests the plain `Entry` builder cannot express.
    struct MetaEntry {
        name: &'static str,
        mode: u32,
        kind: u8,
        link: &'static str,
        data: &'static [u8],
        uid: u32,
        gid: u32,
        pax: &'static [(&'static str, &'static str)],
    }

    fn tar_meta(entries: &[MetaEntry]) -> Vec<u8> {
        fn header(out: &mut Vec<u8>, e: &MetaEntry, data: &[u8]) {
            let mut h = [0u8; 512];
            let mut put = |off: usize, b: &[u8]| h[off..off + b.len()].copy_from_slice(b);
            put(0, e.name.as_bytes());
            put(100, format!("{:07o}\0", e.mode).as_bytes());
            put(108, format!("{:07o}\0", e.uid).as_bytes());
            put(116, format!("{:07o}\0", e.gid).as_bytes());
            put(124, format!("{:011o}\0", data.len()).as_bytes());
            put(136, b"00000000000\0");
            put(148, b"        ");
            put(156, &[e.kind]);
            put(157, e.link.as_bytes());
            put(257, b"ustar\0");
            put(263, b"00");
            let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
            h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
            out.extend_from_slice(&h);
            out.extend_from_slice(data);
            out.resize(out.len().next_multiple_of(512), 0);
        }
        let mut out = Vec::new();
        for e in entries {
            if !e.pax.is_empty() {
                let mut pax = Vec::new();
                for (k, v) in e.pax {
                    pax.extend_from_slice(pax_record(k, v));
                }
                let pax_entry = MetaEntry {
                    name: "PaxHeaders/meta",
                    mode: 0o644,
                    kind: b'x',
                    link: "",
                    data: b"",
                    uid: 0,
                    gid: 0,
                    pax: &[],
                };
                header(&mut out, &pax_entry, &pax);
            }
            header(&mut out, e, e.data);
        }
        out.resize(out.len() + 1024, 0);
        out
    }

    /// `lgetxattr(2)` for assertions; `None` when the attribute is absent.
    #[cfg(target_os = "linux")]
    fn get_xattr(path: &Path, name: &str) -> Option<Vec<u8>> {
        use std::os::unix::ffi::OsStrExt;
        let cpath = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        let cname = std::ffi::CString::new(name).unwrap();
        // SAFETY: both C strings outlive the calls; the buffer is sized
        // by the first call and only written up to its length.
        let len =
            unsafe { libc::lgetxattr(cpath.as_ptr(), cname.as_ptr(), std::ptr::null_mut(), 0) };
        if len < 0 {
            assert_eq!(
                io::Error::last_os_error().raw_os_error(),
                Some(libc::ENODATA),
                "lgetxattr {name} on {}",
                path.display()
            );
            return None;
        }
        let mut buf = vec![0u8; len as usize];
        let got = unsafe {
            libc::lgetxattr(
                cpath.as_ptr(),
                cname.as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        assert_eq!(got, len, "lgetxattr {name} on {}", path.display());
        Some(buf)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn xattr_and_ownership_are_applied_and_security_xattrs_dropped() {
        // Layer 1 declares non-root ownership and user.* xattrs on a
        // directory, a setuid file and a symlink, plus security.*
        // attributes that must be dropped; layer 2 writes another file
        // into the directory, whose deferred metadata must survive it.
        let base = temp("xattr-ownership");
        // SAFETY: geteuid/getegid take no arguments and cannot fail.
        let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let layer1 = gz(&tar_meta(&[
            MetaEntry {
                name: "app/",
                mode: 0o750,
                kind: b'5',
                link: "",
                data: b"",
                uid: 1001,
                gid: 1002,
                pax: &[
                    ("SCHILY.xattr.user.dir", "dv"),
                    ("SCHILY.xattr.security.capability", "cap"),
                ],
            },
            MetaEntry {
                name: "app/run",
                mode: 0o4755,
                kind: b'0',
                link: "",
                data: b"bin",
                uid: 1001,
                gid: 1002,
                pax: &[
                    ("SCHILY.xattr.user.file", "fv"),
                    ("SCHILY.xattr.security.capability", "cap"),
                    ("SCHILY.xattr.security.selinux", "ctx"),
                ],
            },
            MetaEntry {
                name: "app/link",
                mode: 0o777,
                kind: b'2',
                link: "run",
                data: b"",
                uid: 1003,
                gid: 1004,
                // Linux forbids user.* on symlinks; it must degrade to
                // a dropped count, not fail the unpack.
                pax: &[("SCHILY.xattr.user.link", "lv")],
            },
        ]));
        let layer2 = gz(&tar_meta(&[MetaEntry {
            name: "app/other",
            mode: 0o644,
            kind: b'0',
            link: "",
            data: b"upper",
            uid: euid,
            gid: egid,
            pax: &[],
        }]));
        let dir = layout(
            &base,
            &[
                (LAYER_GZIP_MEDIA_TYPE, layer1),
                (LAYER_GZIP_MEDIA_TYPE, layer2),
            ],
            json!({}),
        );
        let out = unpack_layout(&dir, &base.join("rootfs")).unwrap();
        let root = &out.rootfs;
        assert_eq!(get_xattr(&root.join("app"), "user.dir").unwrap(), b"dv");
        assert_eq!(
            get_xattr(&root.join("app/run"), "user.file").unwrap(),
            b"fv"
        );
        assert_eq!(get_xattr(&root.join("app"), "security.capability"), None);
        assert_eq!(
            get_xattr(&root.join("app/run"), "security.capability"),
            None
        );
        assert_eq!(get_xattr(&root.join("app/run"), "security.selinux"), None);
        assert_eq!(get_xattr(&root.join("app/link"), "user.link"), None);
        // 3 security.* by policy + user.link refused by the kernel.
        assert_eq!(out.dropped_xattrs, 4);
        let file_mode = std::fs::metadata(root.join("app/run"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(file_mode & 0o7777, 0o755, "setuid bit must be stripped");
        let dir_meta = std::fs::metadata(root.join("app")).unwrap();
        assert_eq!(dir_meta.permissions().mode() & 0o7777, 0o750);
        if euid == 0 {
            // Ownership can only be asserted where chown is permitted;
            // elsewhere the same entries must show up as dropped.
            assert_eq!((dir_meta.uid(), dir_meta.gid()), (1001, 1002));
            let file_meta = std::fs::metadata(root.join("app/run")).unwrap();
            assert_eq!((file_meta.uid(), file_meta.gid()), (1001, 1002));
            let link_meta = std::fs::symlink_metadata(root.join("app/link")).unwrap();
            assert_eq!((link_meta.uid(), link_meta.gid()), (1003, 1004));
            assert_eq!(out.dropped_ownership, 0);
        } else {
            assert_eq!(out.dropped_ownership, 3, "dir, file and symlink");
        }
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn xattr_pax_uid_gid_override_the_header() {
        let base = temp("xattr-pax-uid");
        // SAFETY: geteuid takes no arguments and cannot fail.
        let euid = unsafe { libc::geteuid() };
        let layer = gz(&tar_meta(&[MetaEntry {
            name: "f",
            mode: 0o644,
            kind: b'0',
            link: "",
            data: b"x",
            uid: 0,
            gid: 0,
            pax: &[("uid", "1005"), ("gid", "1006")],
        }]));
        let dir = layout(&base, &[(LAYER_GZIP_MEDIA_TYPE, layer)], json!({}));
        let out = unpack_layout(&dir, &base.join("rootfs")).unwrap();
        if euid == 0 {
            let meta = std::fs::metadata(out.rootfs.join("f")).unwrap();
            assert_eq!((meta.uid(), meta.gid()), (1005, 1006));
            assert_eq!(out.dropped_ownership, 0);
        } else {
            assert_eq!(out.dropped_ownership, 1);
        }
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn malformed_xattr_name_is_an_unpack_error() {
        for bad in ["SCHILY.xattr.nodot", "SCHILY.xattr.", "SCHILY.xattr.user."] {
            let base = temp("xattr-malformed");
            let pax: &'static [(&'static str, &'static str)] =
                Box::leak(vec![(bad, "v")].into_boxed_slice());
            let layer = gz(&tar_meta(&[MetaEntry {
                name: "f",
                mode: 0o644,
                kind: b'0',
                link: "",
                data: b"x",
                uid: 0,
                gid: 0,
                pax,
            }]));
            let dir = layout(&base, &[(LAYER_GZIP_MEDIA_TYPE, layer)], json!({}));
            let err = unpack_layout(&dir, &base.join("rootfs")).unwrap_err();
            assert!(err.to_string().contains("SCHILY.xattr"), "{bad}: {err}");
            std::fs::remove_dir_all(&base).unwrap();
        }
    }

    #[test]
    fn writer_layout_round_trips_through_reader() {
        let base = temp("roundtrip");
        let dir = base.join("layout");
        write_layout(&dir, "workload", b"binary-bytes", &["/workload".into()]).unwrap();
        let out = unpack_layout(&dir, &base.join("rootfs")).unwrap();
        assert_eq!(
            std::fs::read(out.rootfs.join("workload")).unwrap(),
            b"binary-bytes"
        );
        assert_eq!(out.config.entrypoint, ["/workload"]);
        assert_eq!(out.skipped_special_files, 0);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn digest_mismatch_blob_is_rejected() {
        let base = temp("digest");
        let layer = gz(&tar(&[file("a", 0o644, b"data")]));
        let dir = layout(&base, &[(LAYER_GZIP_MEDIA_TYPE, layer.clone())], json!({}));
        // Corrupt the layer blob on disk; its name no longer matches.
        let blob = dir.join("blobs/sha256").join(&digest(&layer)[7..]);
        let mut tampered = layer.clone();
        tampered[0] ^= 0xff; // same length, so the digest check is what fires
        std::fs::write(&blob, tampered).unwrap();
        let err = unpack_layout(&dir, &base.join("rootfs")).unwrap_err();
        assert!(err.to_string().contains("digest mismatch"), "{err}");
        assert!(err.to_string().contains(&digest(&layer)), "{err}");
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn hostile_layer_cannot_write_outside_rootfs() {
        for (tag, entries) in [
            ("dotdot", vec![file("../escape", 0o644, b"x")]),
            ("absolute", vec![file("/escape", 0o644, b"x")]),
            (
                "escaping-symlink",
                vec![Entry {
                    name: "a/link",
                    mode: 0o777,
                    kind: b'2',
                    link: "../../etc",
                    data: b"",
                }],
            ),
            (
                "symlink-chain-escape",
                vec![
                    Entry {
                        name: "a/b/link",
                        mode: 0o777,
                        kind: b'2',
                        link: "../../y",
                        data: b"",
                    },
                    Entry {
                        name: "c",
                        mode: 0o777,
                        kind: b'2',
                        link: "a/b/link/../../etc",
                        data: b"",
                    },
                ],
            ),
            (
                "escaping-hardlink",
                vec![Entry {
                    name: "hard",
                    mode: 0o644,
                    kind: b'1',
                    link: "../outside",
                    data: b"",
                }],
            ),
        ] {
            let base = temp(tag);
            let layer = gz(&tar(&entries));
            let dir = layout(&base, &[(LAYER_GZIP_MEDIA_TYPE, layer)], json!({}));
            let err = unpack_layout(&dir, &base.join("rootfs")).unwrap_err();
            assert!(
                err.to_string().contains("escape") || err.to_string().contains("absolute"),
                "{tag}: {err}"
            );
            assert!(!base.join("escape").exists(), "{tag} wrote outside");
            std::fs::remove_dir_all(&base).unwrap();
        }
    }

    #[test]
    fn writes_through_planted_symlink_dir_are_rejected() {
        // Lower layer plants `dir -> sub` (inside, so the link itself is
        // legal); an upper layer writing `dir/evil` must not follow it.
        let base = temp("symlink-dir");
        let layer1 = gz(&tar(&[
            file("sub/keep", 0o644, b"x"),
            Entry {
                name: "dir",
                mode: 0o777,
                kind: b'2',
                link: "sub",
                data: b"",
            },
        ]));
        let layer2 = gz(&tar(&[file("dir/evil", 0o644, b"x")]));
        let dir = layout(
            &base,
            &[
                (LAYER_GZIP_MEDIA_TYPE, layer1),
                (LAYER_GZIP_MEDIA_TYPE, layer2),
            ],
            json!({}),
        );
        let err = unpack_layout(&dir, &base.join("rootfs")).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
        assert!(!base.join("rootfs/sub/evil").exists());
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// Leaks a string to `&'static str` so tests can build entries with
    /// computed (long) names/targets.
    fn leak(s: String) -> &'static str {
        Box::leak(s.into_boxed_str())
    }

    /// One pax extended-header record (`<len> <key>=<value>\n`).
    fn pax_record(key: &str, value: &str) -> &'static [u8] {
        let body = format!(" {key}={value}\n");
        let mut len = body.len() + 1;
        while len.to_string().len() + body.len() != len {
            len = len.to_string().len() + body.len();
        }
        Box::leak(format!("{len}{body}").into_bytes().into_boxed_slice())
    }

    #[test]
    fn pax_and_gnu_long_paths_and_link_names_are_not_truncated() {
        // >100-byte path via a pax header, >100-byte symlink target via
        // pax linkpath, and a second >100-byte path via a GNU longname
        // record. header.path_bytes() would silently truncate all three
        // to the 100-byte ustar fields.
        let base = temp("long-names");
        let long_dir = format!("{}/{}", "a".repeat(60), "b".repeat(60));
        let long_file = format!("{long_dir}/file");
        let long_target = format!("{}/{}", "c".repeat(60), "d".repeat(60));
        let gnu_file = format!("{}/{}/gnu-file", "e".repeat(60), "f".repeat(60));
        let layer = gz(&tar(&[
            Entry {
                name: "PaxHeaders/file",
                mode: 0o644,
                kind: b'x',
                link: "",
                data: pax_record("path", &long_file),
            },
            file(leak(long_file[..100].to_owned()), 0o644, b"pax-data"),
            Entry {
                name: "PaxHeaders/link",
                mode: 0o644,
                kind: b'x',
                link: "",
                data: pax_record("linkpath", &long_target),
            },
            Entry {
                name: "long-link",
                mode: 0o777,
                kind: b'2',
                link: leak(long_target[..100].to_owned()),
                data: b"",
            },
            Entry {
                name: "././@LongLink",
                mode: 0o644,
                kind: b'L',
                link: "",
                data: Box::leak(format!("{gnu_file}\0").into_bytes().into_boxed_slice()),
            },
            file(leak(gnu_file[..100].to_owned()), 0o644, b"gnu-data"),
        ]));
        let dir = layout(&base, &[(LAYER_GZIP_MEDIA_TYPE, layer)], json!({}));
        let out = unpack_layout(&dir, &base.join("rootfs")).unwrap();
        assert_eq!(
            std::fs::read(out.rootfs.join(&long_file)).unwrap(),
            b"pax-data",
            "pax long path must land at the full path"
        );
        assert_eq!(
            std::fs::read_link(out.rootfs.join("long-link")).unwrap(),
            Path::new(&long_target),
            "pax long link name must be preserved in full"
        );
        assert_eq!(
            std::fs::read(out.rootfs.join(&gnu_file)).unwrap(),
            b"gnu-data",
            "GNU longname path must land at the full path"
        );
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn whiteout_of_explicit_dir_and_dir_replaced_by_symlink() {
        // Whiteout of a dir that had an explicit mode: unpack must
        // succeed (the deferred chmod must not hit a missing path).
        let base = temp("whiteout-dir");
        let layer1 = gz(&tar(&[
            Entry {
                name: "d/",
                mode: 0o755,
                kind: b'5',
                link: "",
                data: b"",
            },
            file("d/f", 0o644, b"x"),
        ]));
        let layer2 = gz(&tar(&[file(".wh.d", 0o644, b"")]));
        let dir = layout(
            &base,
            &[
                (LAYER_GZIP_MEDIA_TYPE, layer1),
                (LAYER_GZIP_MEDIA_TYPE, layer2),
            ],
            json!({}),
        );
        let out = unpack_layout(&dir, &base.join("rootfs")).unwrap();
        assert!(
            std::fs::symlink_metadata(out.rootfs.join("d")).is_err(),
            "whiteout removes the explicit dir"
        );
        std::fs::remove_dir_all(&base).unwrap();

        // Dir replaced by a symlink: the deferred dir mode must not be
        // applied through the link to its target.
        let base = temp("dir-to-symlink");
        let layer1 = gz(&tar(&[
            Entry {
                name: "d/",
                mode: 0o751,
                kind: b'5',
                link: "",
                data: b"",
            },
            file("t", 0o644, b"x"),
        ]));
        let layer2 = gz(&tar(&[Entry {
            name: "d",
            mode: 0o777,
            kind: b'2',
            link: "t",
            data: b"",
        }]));
        let dir = layout(
            &base,
            &[
                (LAYER_GZIP_MEDIA_TYPE, layer1),
                (LAYER_GZIP_MEDIA_TYPE, layer2),
            ],
            json!({}),
        );
        let out = unpack_layout(&dir, &base.join("rootfs")).unwrap();
        assert_eq!(
            std::fs::read_link(out.rootfs.join("d")).unwrap(),
            Path::new("t")
        );
        let mode = std::fs::metadata(out.rootfs.join("t"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o644, "stale dir mode must not chmod t");
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn absolute_symlinks_are_preserved_but_never_followed() {
        // Real images ship absolute links (ca-certificates style); they
        // resolve inside the rootfs after pivot_root, so preserve them.
        let base = temp("abs-symlink");
        let layer = gz(&tar(&[
            file("usr/bin/foo", 0o755, b"bin"),
            Entry {
                name: "bin-foo",
                mode: 0o777,
                kind: b'2',
                link: "/usr/bin/foo",
                data: b"",
            },
        ]));
        let dir = layout(&base, &[(LAYER_GZIP_MEDIA_TYPE, layer)], json!({}));
        let out = unpack_layout(&dir, &base.join("rootfs")).unwrap();
        assert_eq!(
            std::fs::read_link(out.rootfs.join("bin-foo")).unwrap(),
            Path::new("/usr/bin/foo"),
            "absolute symlink target preserved verbatim"
        );
        std::fs::remove_dir_all(&base).unwrap();

        // But an absolute symlink dir must never be written through: a
        // planted `d -> <host dir>` plus an upper-layer `d/evil` is
        // rejected and writes nothing outside the rootfs.
        let base = temp("abs-symlink-dir");
        let outside = base.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let layer1 = gz(&tar(&[Entry {
            name: "d",
            mode: 0o777,
            kind: b'2',
            link: leak(outside.to_string_lossy().into_owned()),
            data: b"",
        }]));
        let layer2 = gz(&tar(&[file("d/evil", 0o644, b"x")]));
        let dir = layout(
            &base,
            &[
                (LAYER_GZIP_MEDIA_TYPE, layer1),
                (LAYER_GZIP_MEDIA_TYPE, layer2),
            ],
            json!({}),
        );
        let err = unpack_layout(&dir, &base.join("rootfs")).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
        assert!(!outside.join("evil").exists(), "wrote outside the rootfs");
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// A GNU old-format sparse entry: typeflag `S`, GNU magic, sparse
    /// extent table at offset 386 (4 x {offset, numbytes} octal),
    /// `realsize` at 483. Stored data is the extents concatenated, each
    /// extent 512-aligned in the archive as GNU tar writes it.
    fn sparse_tar(name: &str, extents: &[(u64, &[u8])], realsize: u64) -> Vec<u8> {
        let stored: usize = extents.iter().map(|(_, d)| d.len()).sum();
        let mut h = [0u8; 512];
        let mut put = |off: usize, s: &[u8]| h[off..off + s.len()].copy_from_slice(s);
        put(0, name.as_bytes());
        put(100, b"0000644\0");
        put(108, b"0000000\0");
        put(116, b"0000000\0");
        put(124, format!("{stored:011o}\0").as_bytes());
        put(136, b"00000000000\0");
        put(148, b"        ");
        put(156, b"S");
        put(257, b"ustar ");
        put(263, b" \0");
        for (i, (off, data)) in extents.iter().enumerate() {
            put(386 + i * 24, format!("{off:011o}\0").as_bytes());
            put(398 + i * 24, format!("{:011o}\0", data.len()).as_bytes());
        }
        put(483, format!("{realsize:011o}\0").as_bytes());
        let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        let mut out = h.to_vec();
        for (_, data) in extents {
            out.extend_from_slice(data);
        }
        out.resize(out.len().next_multiple_of(512) + 1024, 0);
        out
    }

    #[test]
    fn gnu_sparse_file_unpacks_with_full_logical_content() {
        // A sparse entry must not vanish silently: the file lands with
        // holes expanded to zeros.
        let base = temp("sparse");
        let head = [b'A'; 512];
        let layer = gz(&sparse_tar(
            "big",
            &[(0, &head), (8192, b"tail!")],
            8192 + 5,
        ));
        let dir = layout(&base, &[(LAYER_GZIP_MEDIA_TYPE, layer)], json!({}));
        let out = unpack_layout(&dir, &base.join("rootfs")).unwrap();
        let data = std::fs::read(out.rootfs.join("big")).unwrap();
        assert_eq!(data.len(), 8192 + 5, "logical size, holes included");
        assert_eq!(&data[..512], &head);
        assert!(data[512..8192].iter().all(|&b| b == 0), "hole is zeros");
        assert_eq!(&data[8192..], b"tail!");
        assert_eq!(out.skipped_special_files, 0);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn unknown_entry_type_is_a_loud_error_not_a_silent_drop() {
        let base = temp("unknown-type");
        let layer = gz(&tar(&[Entry {
            name: "vol",
            mode: 0o644,
            kind: b'V', // GNU volume header; not a filesystem object we know
            link: "",
            data: b"",
        }]));
        let dir = layout(&base, &[(LAYER_GZIP_MEDIA_TYPE, layer)], json!({}));
        let err = unpack_layout(&dir, &base.join("rootfs")).unwrap_err();
        assert!(
            err.to_string().contains("unsupported tar entry type"),
            "{err}"
        );
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn explicit_dir_entry_replaces_a_symlink() {
        // Layer 1 leaves `d -> real` and `e -> <host dir>`; layer 2 has
        // explicit dir entries for both. Replacing the final component
        // must work and must not touch the link targets.
        let base = temp("dir-over-symlink");
        let outside = base.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let layer1 = gz(&tar(&[
            file("real/f", 0o644, b"keep"),
            Entry {
                name: "d",
                mode: 0o777,
                kind: b'2',
                link: "real",
                data: b"",
            },
            Entry {
                name: "e",
                mode: 0o777,
                kind: b'2',
                link: leak(outside.to_string_lossy().into_owned()),
                data: b"",
            },
        ]));
        let layer2 = gz(&tar(&[
            Entry {
                name: "d/",
                mode: 0o755,
                kind: b'5',
                link: "",
                data: b"",
            },
            file("d/g", 0o644, b"upper"),
            Entry {
                name: "e/",
                mode: 0o755,
                kind: b'5',
                link: "",
                data: b"",
            },
            file("e/h", 0o644, b"upper"),
        ]));
        let dir = layout(
            &base,
            &[
                (LAYER_GZIP_MEDIA_TYPE, layer1),
                (LAYER_GZIP_MEDIA_TYPE, layer2),
            ],
            json!({}),
        );
        let out = unpack_layout(&dir, &base.join("rootfs")).unwrap();
        for name in ["d", "e"] {
            let meta = std::fs::symlink_metadata(out.rootfs.join(name)).unwrap();
            assert!(meta.is_dir(), "{name} is a real directory now");
        }
        assert_eq!(std::fs::read(out.rootfs.join("d/g")).unwrap(), b"upper");
        assert_eq!(std::fs::read(out.rootfs.join("e/h")).unwrap(), b"upper");
        assert_eq!(
            std::fs::read(out.rootfs.join("real/f")).unwrap(),
            b"keep",
            "the relative link target is untouched"
        );
        assert!(
            !outside.join("h").exists(),
            "wrote through the absolute link"
        );
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn nested_image_index_is_followed() {
        // index.json -> index blob -> manifest, as multi-arch layout
        // copies produce. The nested index is digest-verified and
        // arch-selected like the top level.
        let base = temp("nested-index");
        let layer = gz(&tar(&[file("a", 0o644, b"data")]));
        let dir = layout(&base, &[(LAYER_GZIP_MEDIA_TYPE, layer)], json!({}));
        let top: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.join("index.json")).unwrap()).unwrap();
        let manifest_desc = top["manifests"][0].clone();
        let nested = serde_json::to_vec(&json!({
            "schemaVersion": 2, "mediaType": INDEX_MEDIA_TYPE,
            "manifests": [manifest_desc],
        }))
        .unwrap();
        let nested_digest = digest(&nested);
        std::fs::write(dir.join("blobs/sha256").join(&nested_digest[7..]), &nested).unwrap();
        let outer = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "manifests": [{"mediaType": INDEX_MEDIA_TYPE,
                           "digest": nested_digest, "size": nested.len(),
                           "platform": {"architecture": arch(), "os": "linux"}}],
        }))
        .unwrap();
        std::fs::write(dir.join("index.json"), outer).unwrap();
        let out = unpack_layout(&dir, &base.join("rootfs")).unwrap();
        assert_eq!(std::fs::read(out.rootfs.join("a")).unwrap(), b"data");
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn whiteout_then_implicit_recreate_does_not_inherit_stale_dir_mode() {
        // The one case only forget_dir_meta protects: layer 2 whiteouts
        // `d` and recreates it implicitly via `d/g` (no explicit `d/`
        // entry), so the recreated dir must not get layer 1's 0751.
        let base = temp("whiteout-recreate");
        let layer1 = gz(&tar(&[
            Entry {
                name: "d/",
                mode: 0o751,
                kind: b'5',
                link: "",
                data: b"",
            },
            file("d/f", 0o644, b"lower"),
        ]));
        let layer2 = gz(&tar(&[
            file(".wh.d", 0o644, b""),
            file("d/g", 0o644, b"upper"),
        ]));
        let dir = layout(
            &base,
            &[
                (LAYER_GZIP_MEDIA_TYPE, layer1),
                (LAYER_GZIP_MEDIA_TYPE, layer2),
            ],
            json!({}),
        );
        let out = unpack_layout(&dir, &base.join("rootfs")).unwrap();
        assert_eq!(std::fs::read(out.rootfs.join("d/g")).unwrap(), b"upper");
        assert!(!out.rootfs.join("d/f").exists());
        let mode = std::fs::metadata(out.rootfs.join("d"))
            .unwrap()
            .permissions()
            .mode();
        assert_ne!(mode & 0o777, 0o751, "stale deferred mode applied");
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn no_manifest_for_host_arch_is_a_clear_error() {
        let base = temp("arch");
        let layer = gz(&tar(&[file("a", 0o644, b"x")]));
        let dir = layout(&base, &[(LAYER_GZIP_MEDIA_TYPE, layer)], json!({}));
        // Rewrite the index to offer only some other architecture.
        let other = if arch() == "amd64" { "arm64" } else { "amd64" };
        let mut index: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.join("index.json")).unwrap()).unwrap();
        index["manifests"][0]["platform"]["architecture"] = json!(other);
        std::fs::write(dir.join("index.json"), serde_json::to_vec(&index).unwrap()).unwrap();
        let err = unpack_layout(&dir, &base.join("rootfs")).unwrap_err();
        assert!(err.to_string().contains(other), "{err}");
        assert!(err.to_string().contains(arch()), "{err}");
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// A layer holding one pax GNU sparse entry: pax header with the
    /// given version/name/realsize, then the dummy-named file entry
    /// carrying `stored` (sparse map + stored chunks).
    fn sparse_layer(
        major: &str,
        minor: &str,
        name: &'static str,
        realsize: &str,
        mode: u32,
        stored: Vec<u8>,
    ) -> Vec<u8> {
        let mut pax = Vec::new();
        for (k, v) in [
            ("GNU.sparse.major", major),
            ("GNU.sparse.minor", minor),
            ("GNU.sparse.name", name),
            ("GNU.sparse.realsize", realsize),
        ] {
            pax.extend_from_slice(pax_record(k, v));
        }
        let pax: &'static [u8] = Box::leak(pax.into_boxed_slice());
        let stored: &'static [u8] = Box::leak(stored.into_boxed_slice());
        gz(&tar(&[
            Entry {
                name: "PaxHeaders/big",
                mode: 0o644,
                kind: b'x',
                link: "",
                data: pax,
            },
            file("./GNUSparseFile.1234/big", mode, stored),
        ]))
    }

    /// GNU tar's stored form: fragment count line, offset/size lines
    /// (including the zero-size terminator at the real size), a NUL,
    /// zero padding to 512, then the stored chunks.
    fn gnu_sparse_stored(fragments: &[(u64, &[u8])], realsize: u64) -> Vec<u8> {
        let mut out = format!("{}\n", fragments.len() + 1).into_bytes();
        for (offset, chunk) in fragments {
            out.extend_from_slice(format!("{offset}\n{}\n", chunk.len()).as_bytes());
        }
        out.extend_from_slice(format!("{realsize}\n0\n\0").as_bytes());
        out.resize(out.len().next_multiple_of(512), 0);
        for (_, chunk) in fragments {
            out.extend_from_slice(chunk);
        }
        out
    }

    #[test]
    fn pax_gnu_sparse_1_0_expands_to_the_logical_file() {
        // Holes at the start, middle, and end; the real path is nested
        // and the mode carries setuid, which must be stripped like a
        // regular file's.
        let base = temp("pax-sparse");
        let stored = gnu_sparse_stored(&[(4, b"HELLO"), (20, b"WORLD!")], 30);
        let layer = sparse_layer("1", "0", "sub/big", "30", 0o4755, stored);
        let dir = layout(&base, &[(LAYER_GZIP_MEDIA_TYPE, layer)], json!({}));
        let out = unpack_layout(&dir, &base.join("rootfs")).unwrap();
        let mut logical = vec![0u8; 30];
        logical[4..9].copy_from_slice(b"HELLO");
        logical[20..26].copy_from_slice(b"WORLD!");
        assert_eq!(std::fs::read(out.rootfs.join("sub/big")).unwrap(), logical);
        assert!(
            !out.rootfs.join("GNUSparseFile.1234").exists(),
            "dummy sparse path must not be created"
        );
        let mode = std::fs::metadata(out.rootfs.join("sub/big"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o755, "setuid bit must be stripped");
        std::fs::remove_dir_all(&base).unwrap();

        // The comma form (offset,size lines, empty-line terminator,
        // chunks immediately after) expands the same way.
        let base = temp("pax-sparse-comma");
        let stored = b"4,5\n20,6\n\nHELLOWORLD!".to_vec();
        let layer = sparse_layer("1", "0", "big", "30", 0o644, stored);
        let dir = layout(&base, &[(LAYER_GZIP_MEDIA_TYPE, layer)], json!({}));
        let out = unpack_layout(&dir, &base.join("rootfs")).unwrap();
        assert_eq!(std::fs::read(out.rootfs.join("big")).unwrap(), logical);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn pax_gnu_sparse_malformed_map_is_refused() {
        // Each stored form is malformed a different way; none may land
        // a file at the real or the dummy path.
        for (tag, stored) in [
            // Overlapping fragments.
            (
                "overlap",
                gnu_sparse_stored(&[(4, b"HELLO"), (8, b"WORLD!")], 30),
            ),
            // Out of order.
            (
                "order",
                gnu_sparse_stored(&[(20, b"WORLD!"), (4, b"HELLO")], 30),
            ),
            // Fragment extends past realsize.
            ("past-end", gnu_sparse_stored(&[(28, b"HELLO")], 30)),
            // Map promises 5 stored bytes, data holds 3.
            ("truncated", {
                let mut stored = gnu_sparse_stored(&[(4, b"HELLO")], 30);
                stored.truncate(stored.len() - 2);
                stored
            }),
            // Extra stored bytes the map does not describe.
            ("extra", {
                let mut stored = gnu_sparse_stored(&[(4, b"HELLO")], 30);
                stored.extend_from_slice(b"junk");
                stored
            }),
        ] {
            let base = temp(&format!("pax-sparse-{tag}"));
            let layer = sparse_layer("1", "0", "big", "30", 0o644, stored);
            let dir = layout(&base, &[(LAYER_GZIP_MEDIA_TYPE, layer)], json!({}));
            let err = unpack_layout(&dir, &base.join("rootfs")).unwrap_err();
            assert!(err.to_string().contains("GNU sparse"), "{tag}: {err}");
            assert!(err.to_string().contains("big"), "{tag}: {err}");
            assert!(!base.join("rootfs/big").exists(), "{tag} created big");
            assert!(
                !base.join("rootfs/GNUSparseFile.1234").exists(),
                "{tag} created the dummy path"
            );
            std::fs::remove_dir_all(&base).unwrap();
        }
    }

    #[test]
    fn pax_gnu_sparse_non_1_0_is_still_refused() {
        for (tag, major, minor) in [("v01", "0", "1"), ("v11", "1", "1")] {
            let base = temp(&format!("pax-sparse-{tag}"));
            let stored = gnu_sparse_stored(&[(4, b"HELLO")], 30);
            let layer = sparse_layer(major, minor, "big", "30", 0o644, stored);
            let dir = layout(&base, &[(LAYER_GZIP_MEDIA_TYPE, layer)], json!({}));
            let err = unpack_layout(&dir, &base.join("rootfs")).unwrap_err();
            assert!(err.to_string().contains("GNU sparse"), "{tag}: {err}");
            assert!(err.to_string().contains("not 1.0"), "{tag}: {err}");
            assert!(!base.join("rootfs/big").exists(), "{tag} created big");
            assert!(
                !base.join("rootfs/GNUSparseFile.1234").exists(),
                "{tag} created the dummy path"
            );
            std::fs::remove_dir_all(&base).unwrap();
        }
    }

    #[test]
    fn multi_member_gzip_layer_unpacks_every_member() {
        // Concatenated gzip members are valid gzip; a single-member
        // decoder silently drops everything after the first member.
        let base = temp("multi-gzip");
        let mut layer = gz(&tar(&[file("a", 0o644, b"first")]));
        layer.extend_from_slice(&gz(&tar(&[file("b", 0o644, b"second")])));
        let dir = layout(&base, &[(LAYER_GZIP_MEDIA_TYPE, layer)], json!({}));
        let out = unpack_layout(&dir, &base.join("rootfs")).unwrap();
        assert_eq!(std::fs::read(out.rootfs.join("a")).unwrap(), b"first");
        assert_eq!(std::fs::read(out.rootfs.join("b")).unwrap(), b"second");
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn whiteout_with_missing_parent_creates_nothing() {
        // A whiteout hides a lower-layer object; with no parent
        // directory there is nothing to hide, and the whiteout must
        // not create the directories it names.
        let base = temp("whiteout-no-parent");
        let layer1 = gz(&tar(&[file("x", 0o644, b"keep")]));
        let layer2 = gz(&tar(&[
            file("a/b/.wh.c", 0o644, b""),
            file("d/.wh..wh..opq", 0o644, b""),
            file(".wh.not-there", 0o644, b""),
        ]));
        let dir = layout(
            &base,
            &[
                (LAYER_GZIP_MEDIA_TYPE, layer1),
                (LAYER_GZIP_MEDIA_TYPE, layer2),
            ],
            json!({}),
        );
        let out = unpack_layout(&dir, &base.join("rootfs")).unwrap();
        assert_eq!(std::fs::read(out.rootfs.join("x")).unwrap(), b"keep");
        assert!(!out.rootfs.join("a").exists(), "whiteout created a/");
        assert!(!out.rootfs.join("d").exists(), "opaque whiteout created d/");
        std::fs::remove_dir_all(&base).unwrap();

        // But a whiteout under a symlinked parent is still rejected:
        // descending would delete through the link.
        let base = temp("whiteout-symlink-parent");
        let layer1 = gz(&tar(&[
            file("real/c", 0o644, b"keep"),
            Entry {
                name: "link",
                mode: 0o777,
                kind: b'2',
                link: "real",
                data: b"",
            },
        ]));
        let layer2 = gz(&tar(&[file("link/.wh.c", 0o644, b"")]));
        let dir = layout(
            &base,
            &[
                (LAYER_GZIP_MEDIA_TYPE, layer1),
                (LAYER_GZIP_MEDIA_TYPE, layer2),
            ],
            json!({}),
        );
        let err = unpack_layout(&dir, &base.join("rootfs")).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
        assert_eq!(
            std::fs::read(base.join("rootfs/real/c")).unwrap(),
            b"keep",
            "whiteout must not delete through the symlink"
        );
        std::fs::remove_dir_all(&base).unwrap();
    }
}
