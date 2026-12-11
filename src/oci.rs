//! Minimal OCI image layout writer: one uncompressed tar layer holding a
//! single static binary, plus its config, manifest and index. Used to package
//! test workloads without a registry or external tools (RULES.md #9).
// shortcut: single file, single layer, uncompressed; extend when real images
// (multi-layer, gzip) are needed.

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
