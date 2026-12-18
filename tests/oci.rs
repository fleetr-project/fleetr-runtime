//! Linux-only integration test (runs a Linux static workload binary); on non-Linux targets the
//! crate compiles with the stub Runtime and this file is empty
//! (fleetr-runtime#13).
#![cfg(target_os = "linux")]

//! Packages the static test workload (testdata/workload.rs) as an OCI layout,
//! validates the layout's structure and digests, then runs the binary taken
//! back out of the layer: it must print, answer on its port, and exit 0 on
//! SIGTERM. Needs no root and no network beyond loopback.

use fleetr_runtime::oci::{self, digest};
use serde_json::Value;
use std::io::{BufRead, BufReader, Read};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn build_workload() -> PathBuf {
    let out = Path::new(env!("CARGO_TARGET_TMPDIR")).join("oci-workload");
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let res = Command::new(rustc)
        .args(["-O", "-C", "target-feature=+crt-static", "-o"])
        .arg(&out)
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/workload.rs"))
        .output()
        .unwrap();
    assert!(
        res.status.success(),
        "{}",
        String::from_utf8_lossy(&res.stderr)
    );
    out
}

/// True if the ELF64 file has no PT_INTERP header, i.e. is statically linked.
fn is_static_elf(b: &[u8]) -> bool {
    assert_eq!(&b[..5], b"\x7fELF\x02", "not ELF64");
    let u16_at = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]) as usize;
    let phoff = u64::from_le_bytes(b[0x20..0x28].try_into().unwrap()) as usize;
    let (size, num) = (u16_at(0x36), u16_at(0x38));
    (0..num).all(|i| {
        let o = phoff + i * size;
        u32::from_le_bytes(b[o..o + 4].try_into().unwrap()) != 3 // PT_INTERP
    })
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// Reads a blob through its descriptor, checking digest and size.
fn blob(dir: &Path, desc: &Value, media_type: &str) -> Vec<u8> {
    assert_eq!(desc["mediaType"], media_type);
    let d = desc["digest"].as_str().unwrap();
    let data = std::fs::read(
        dir.join("blobs/sha256")
            .join(d.strip_prefix("sha256:").unwrap()),
    )
    .unwrap();
    assert_eq!(digest(&data), d, "blob content does not match its digest");
    assert_eq!(desc["size"].as_u64().unwrap(), data.len() as u64);
    data
}

/// Parses a single-file ustar archive into (name, mode, content).
fn untar_one(tar: &[u8]) -> (String, u32, Vec<u8>) {
    let h = &tar[..512];
    let field = |r: std::ops::Range<usize>| {
        std::str::from_utf8(&h[r])
            .unwrap()
            .trim_matches(['\0', ' '])
            .to_string()
    };
    assert_eq!(&h[257..263], b"ustar\0");
    assert_eq!(h[156], b'0', "regular file");
    let mut blank = h.to_vec();
    blank[148..156].fill(b' ');
    let sum: u32 = blank.iter().map(|&b| u32::from(b)).sum();
    assert_eq!(
        u32::from_str_radix(&field(148..156), 8).unwrap(),
        sum,
        "checksum"
    );
    let size = usize::from_str_radix(&field(124..136), 8).unwrap();
    let padded = size.next_multiple_of(512);
    assert_eq!(
        tar.len(),
        512 + padded + 1024,
        "exactly one entry plus end marker"
    );
    assert!(tar[512 + size..].iter().all(|&b| b == 0));
    let mode = u32::from_str_radix(&field(100..108), 8).unwrap();
    (field(0..100), mode, tar[512..512 + size].to_vec())
}

#[test]
fn layout_round_trips_a_working_static_workload() {
    let bin = std::fs::read(build_workload()).unwrap();
    assert!(is_static_elf(&bin), "workload must be statically linked");

    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("oci-layout");
    let _ = std::fs::remove_dir_all(&dir);
    let args = vec!["/w".to_string(), "8080".to_string()];
    let manifest_digest = oci::write_layout(&dir, "w", &bin, &args).unwrap();

    assert_eq!(
        read_json(&dir.join("oci-layout"))["imageLayoutVersion"],
        "1.0.0"
    );
    let index = read_json(&dir.join("index.json"));
    assert_eq!(index["schemaVersion"], 2);
    let descs = index["manifests"].as_array().unwrap();
    assert_eq!(descs.len(), 1);
    assert_eq!(descs[0]["digest"], manifest_digest);
    let manifest: Value =
        serde_json::from_slice(&blob(&dir, &descs[0], oci::MANIFEST_MEDIA_TYPE)).unwrap();
    assert_eq!(manifest["schemaVersion"], 2);
    let config: Value =
        serde_json::from_slice(&blob(&dir, &manifest["config"], oci::CONFIG_MEDIA_TYPE)).unwrap();
    let layers = manifest["layers"].as_array().unwrap();
    assert_eq!(layers.len(), 1);
    let layer = blob(&dir, &layers[0], oci::LAYER_MEDIA_TYPE);
    assert_eq!(config["os"], "linux");
    assert_eq!(config["config"]["Entrypoint"], serde_json::json!(args));
    assert_eq!(
        config["rootfs"]["diff_ids"],
        serde_json::json!([digest(&layer)])
    );
    assert_eq!(
        std::fs::read_dir(dir.join("blobs/sha256")).unwrap().count(),
        3
    );

    let (name, mode, content) = untar_one(&layer);
    assert_eq!((name.as_str(), mode), ("w", 0o755));
    assert_eq!(content, bin);

    // Run the binary extracted from the layer.
    let exe = dir.join("extracted-w");
    std::fs::write(&exe, &content).unwrap();
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(mode)).unwrap();
    let mut child = Command::new(&exe)
        .arg("0")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let port = line
        .trim()
        .strip_prefix("listening on 0.0.0.0:")
        .unwrap_or_else(|| panic!("{line:?}"));
    let mut reply = String::new();
    TcpStream::connect(format!("127.0.0.1:{port}"))
        .unwrap()
        .read_to_string(&mut reply)
        .unwrap();
    assert_eq!(reply, "ok\n");
    // SAFETY: plain kill(2) on our own child's pid.
    assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGTERM) }, 0);
    let status = child.wait().unwrap();
    assert_eq!(
        status.code(),
        Some(0),
        "SIGTERM must exit 0 via the handler: {status}"
    );
}

#[test]
fn layout_is_reproducible() {
    let base = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let a = oci::write_layout(&base.join("oci-a"), "x", b"data", &["/x".into()]).unwrap();
    let b = oci::write_layout(&base.join("oci-b"), "x", b"data", &["/x".into()]).unwrap();
    assert_eq!(a, b);
    assert!(oci::write_layout(&base.join("oci-c"), "a/b", b"", &[]).is_err());
}
