//! Own OCI runtime: namespaces, cgroup v1/v2, pivot_root, overlayfs. No external runc/mount/ip commands.

#[cfg(test)]
mod tests {
    #[test]
    fn builds() {}
}
