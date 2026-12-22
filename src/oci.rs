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

/// Picks the manifest descriptor for the host arch from `index.json`.
/// Descriptors without a platform (as [`write_layout`] writes) match any
/// host; an exact arch+linux platform wins over a platform-less one.
fn select_manifest(index: &serde_json::Value) -> io::Result<serde_json::Value> {
    let manifests = index["manifests"]
        .as_array()
        .ok_or_else(|| invalid("index.json has no manifests array".into()))?;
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
            "no manifest for linux/{host} in index.json (available: {})",
            available.join(", ")
        ))
    })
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

/// Validates a symlink target: relative, and resolving it lexically from
/// the link's parent directory stays inside the rootfs.
fn check_symlink_target(parent: &[PathBuf], raw: &[u8]) -> io::Result<PathBuf> {
    if raw.first() == Some(&b'/') {
        return Err(invalid(format!(
            "symlink target {:?} is absolute; it would escape the rootfs",
            String::from_utf8_lossy(raw)
        )));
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

struct Unpacker {
    root: PathBuf,
    /// Directory modes to apply after all layers (deepest last wins per
    /// path), deferred so a read-only dir does not block later entries.
    dir_modes: BTreeMap<PathBuf, u32>,
    skipped_special_files: usize,
}

impl Unpacker {
    fn apply_whiteout(&mut self, parent: &[PathBuf], name: &[u8]) -> io::Result<bool> {
        if name == b".wh..wh..opq" {
            // Opaque dir: hide everything lower layers put in the parent.
            let dir = create_parents(&self.root, parent)?;
            for entry in std::fs::read_dir(&dir)? {
                remove_tree(&entry?.path())?;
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
            let dir = create_parents(&self.root, parent)?;
            remove_tree(&dir.join(OsStr::from_bytes(victim)))?;
            return Ok(true);
        }
        Ok(false)
    }

    fn unpack_layer(&mut self, data: &[u8], gzip: bool) -> io::Result<()> {
        let reader: Box<dyn Read> = if gzip {
            Box::new(flate2::read::GzDecoder::new(data))
        } else {
            Box::new(data)
        };
        let mut archive = tar::Archive::new(reader);
        for entry in archive.entries()? {
            let mut entry = entry?;
            let header = entry.header().clone();
            let raw_path = header.path_bytes().into_owned();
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
            // shortcut: ownership and xattrs (incl. file capabilities) are
            // dropped; revisit if an image needs them.
            let mode = header.mode().unwrap_or(0o644) & 0o7777 & !0o6000;
            let kind = header.entry_type();
            if kind.is_dir() {
                let dir = create_parents(&self.root, &components)?;
                self.dir_modes.insert(dir, mode);
            } else if kind.is_file() || kind == tar::EntryType::Continuous {
                let dir = create_parents(&self.root, parent)?;
                let path = dir.join(name);
                remove_tree(&path)?;
                let mut file = std::fs::File::create(&path)?;
                io::copy(&mut entry, &mut file)?;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?;
            } else if kind == tar::EntryType::Symlink {
                let raw_target = header
                    .link_name_bytes()
                    .ok_or_else(|| invalid("symlink entry without a target".into()))?
                    .into_owned();
                let target = check_symlink_target(parent, &raw_target)?;
                let dir = create_parents(&self.root, parent)?;
                let path = dir.join(name);
                remove_tree(&path)?;
                std::os::unix::fs::symlink(&target, &path)?;
            } else if kind == tar::EntryType::Link {
                let raw_target = header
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
                remove_tree(&path)?;
                std::fs::hard_link(&src, &path)?;
            } else if matches!(
                kind,
                tar::EntryType::Char | tar::EntryType::Block | tar::EntryType::Fifo
            ) {
                self.skipped_special_files += 1;
            }
            // Other entry types (pax/global headers are consumed by the
            // tar reader) carry no filesystem object; ignore them.
        }
        Ok(())
    }
}

/// Reads the OCI image layout in `layout_dir`, verifies every blob digest,
/// and unpacks its layers (tar or tar+gzip, in order, whiteouts applied)
/// into `rootfs_dir` (created if missing; expected to be fresh). Returns
/// the rootfs path and the image config's Entrypoint/Cmd/Env/WorkingDir.
///
/// Extraction is path-traversal-proof: absolute or `..` entry paths,
/// symlink/hardlink targets escaping the rootfs, and writes through a
/// planted symlink are all rejected, so a hostile layer cannot write
/// outside `rootfs_dir`.
pub fn unpack_layout(layout_dir: &Path, rootfs_dir: &Path) -> io::Result<UnpackedImage> {
    let index = parse_json(&std::fs::read(layout_dir.join("index.json"))?, "index.json")?;
    let manifest_desc = select_manifest(&index)?;
    let manifest = parse_json(
        &read_blob(layout_dir, &manifest_desc, "manifest")?,
        "manifest",
    )?;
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
        dir_modes: BTreeMap::new(),
        skipped_special_files: 0,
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
    // Deferred directory modes, deepest first so a read-only parent does
    // not block chmod of its children.
    let mut dirs: Vec<_> = unpacker.dir_modes.into_iter().collect();
    dirs.sort_by_key(|(p, _)| std::cmp::Reverse(p.components().count()));
    for (dir, mode) in dirs {
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode))?;
    }
    Ok(UnpackedImage {
        rootfs: root,
        config: image_config,
        skipped_special_files: unpacker.skipped_special_files,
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
                "abs-symlink",
                vec![Entry {
                    name: "link",
                    mode: 0o777,
                    kind: b'2',
                    link: "/etc/passwd",
                    data: b"",
                }],
            ),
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
}
