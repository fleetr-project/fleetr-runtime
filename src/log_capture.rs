//! Container stdout/stderr capture (fleetr-runtime#67): the container
//! writes to a FIFO (`<state_dir>/<id>/log.fifo`), a reader thread in
//! this process drains it into the per-container log file
//! (`<state_dir>/<id>/log`, the [`crate::Runtime::log_path`] contract),
//! and [`LogCapture::drain`] hands the undrained bytes to the caller.
//!
//! Why a FIFO and not an anonymous pipe: containers survive an agent
//! restart by re-adoption (fleetr-runtime#12), and an anonymous pipe
//! would die with the agent process -- the container's next write
//! would get `SIGPIPE`/`EPIPE` or block forever. The child opens the
//! FIFO `O_RDWR` and dup2s it onto stdout/stderr, so it holds a read
//! end itself: with no agent reading, output buffers in the pipe
//! (normal pipe backpressure once full, never `SIGPIPE`), and the
//! next agent re-opens the FIFO by path at adoption and resumes
//! draining where the previous one stopped. The trade-off is that a
//! workload can read its own stdout fd and steal output, and a chatty
//! container blocks while no agent is running instead of writing to
//! a file; both are preferable to killing it with `SIGPIPE`.
//! Hypothesis: no workload in the fleet reads its own stdout or
//! depends on writing unbounded output during an agent outage; verify
//! by watching adopted containers' logs after a real agent kill.
//!
//! The log file is bounded by a byte cap: when appending would exceed
//! it, the oldest undrained bytes are dropped (the file is compacted
//! to its undrained tail first), so sustained output rotates instead
//! of filling the disk even if the caller stops draining. Reader
//! appends and [`LogCapture::drain`] take the same lock, so output
//! written continuously during drains is never lost or duplicated --
//! the copytruncate race the previous append-file design had in the
//! integration repo's drain (fleetr `src/oci_runtime.rs`) is closed
//! by construction: a byte is either in the file before a drain (and
//! returned by it) or appended after it (and returned by the next).

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Bytes read from the FIFO per reader-loop iteration. Also the most
/// a single append adds before the cap is re-checked.
const READ_CHUNK: usize = 16 * 1024;

/// How long the reader waits in `poll` before re-checking the
/// shutdown flag. Only bounds shutdown latency when the writer is
/// still open; EOF wakes it immediately.
const POLL_TIMEOUT_MS: i32 = 50;

/// The bounded log file plus how much of it drains have returned.
/// `size` is the tracked file length and `drained <= size` the prefix
/// already handed out; both are reconciled with the real file length
/// on every append/drain, so an external truncation (a pre-upgrade
/// agent still draining by hand) cannot wedge the offsets.
struct LogFile {
    file: File,
    cap: u64,
    size: u64,
    drained: u64,
}

impl LogFile {
    fn open(path: &Path, cap: u64) -> io::Result<LogFile> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .read(true)
            .open(path)?;
        let size = file.metadata()?.len();
        Ok(LogFile {
            file,
            cap,
            size,
            drained: 0,
        })
    }

    /// Adopt the real file length if it changed under us (external
    /// truncation or append), clamping `drained` into range.
    fn reconcile(&mut self) {
        if let Ok(meta) = self.file.metadata() {
            self.size = meta.len();
            self.drained = self.drained.min(self.size);
        }
    }

    /// Read `[from, to)` of the file. Short reads at EOF are returned
    /// as-is; the caller reconciles offsets against what it got.
    fn read_range(&mut self, from: u64, to: u64) -> io::Result<Vec<u8>> {
        let want = to.saturating_sub(from);
        let mut out = Vec::with_capacity(want.min(1 << 20) as usize);
        self.file.seek(SeekFrom::Start(from))?;
        (&self.file).take(want).read_to_end(&mut out)?;
        Ok(out)
    }

    /// Replace the file's contents with `bytes` (at most `cap`).
    fn rewrite(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.file.set_len(0)?;
        self.file.write_all(bytes)?;
        self.size = bytes.len() as u64;
        self.drained = 0;
        Ok(())
    }

    /// Append one chunk from the reader, dropping the oldest
    /// undrained bytes when the cap would be exceeded. On error the
    /// chunk is dropped by the caller and offsets are reconciled
    /// with whatever actually landed in the file.
    fn append(&mut self, chunk: &[u8]) -> io::Result<()> {
        self.reconcile();
        let result = self.append_inner(chunk);
        if result.is_err() {
            self.reconcile();
        }
        result
    }

    fn append_inner(&mut self, chunk: &[u8]) -> io::Result<()> {
        if chunk.len() as u64 > self.cap {
            // A single chunk larger than the whole cap: keep only
            // its tail, which is the newest output there is.
            let keep = &chunk[chunk.len() - self.cap as usize..];
            return self.rewrite(keep);
        }
        if self.size + chunk.len() as u64 > self.cap {
            // Compact to the undrained tail, dropping its oldest
            // bytes if tail + chunk still exceeds the cap.
            let tail = self.read_range(self.drained, self.size)?;
            let room = (self.cap - chunk.len() as u64) as usize;
            let keep = if tail.len() > room {
                &tail[tail.len() - room..]
            } else {
                &tail[..]
            };
            let mut kept = keep.to_vec();
            kept.extend_from_slice(chunk);
            return self.rewrite(&kept);
        }
        self.file.write_all(chunk)?;
        self.size += chunk.len() as u64;
        Ok(())
    }

    /// Return every undrained byte exactly once. The drained prefix
    /// is truncated away when possible; if truncation fails the
    /// offset is kept, so the next drain returns only newer bytes
    /// instead of duplicating these.
    fn drain(&mut self) -> io::Result<Vec<u8>> {
        self.reconcile();
        let out = self.read_range(self.drained, self.size)?;
        self.drained += out.len() as u64;
        if self.drained == self.size && self.size > 0 && self.file.set_len(0).is_ok() {
            self.size = 0;
            self.drained = 0;
        }
        Ok(out)
    }
}

/// One container's log capture: the shared bounded file, the reader
/// thread draining the FIFO into it, and the flags that coordinate
/// the thread with start/stop.
pub(crate) struct LogCapture {
    shared: Arc<Mutex<LogFile>>,
    reader: Mutex<Option<std::thread::JoinHandle<()>>>,
    shutdown: Arc<AtomicBool>,
    /// Set once the container is known to have opened the FIFO for
    /// writing (fresh start: after exec succeeds; adoption: preset,
    /// the writer existed before this process). Before that, a
    /// `POLLHUP`/EOF from the FIFO only means "no writer yet", not
    /// "writer gone", and the reader keeps waiting.
    writer_opened: Arc<AtomicBool>,
}

impl LogCapture {
    /// Spawn the reader thread draining `read_end` (the FIFO's read
    /// end, taken over) into the log file at `log_path`, bounded by
    /// `cap` bytes. The thread is named for `id` so leaks are
    /// visible in thread listings.
    pub(crate) fn spawn(
        id: &str,
        read_end: OwnedFd,
        log_path: &Path,
        cap: u64,
        writer_opened: Arc<AtomicBool>,
    ) -> io::Result<Arc<LogCapture>> {
        let shared = Arc::new(Mutex::new(LogFile::open(log_path, cap)?));
        let shutdown = Arc::new(AtomicBool::new(false));
        // The reader polls, so reads must not block past a chunk.
        // SAFETY: syscall boundary; `read_end` is a live fd we own.
        unsafe {
            let flags = libc::fcntl(read_end.as_raw_fd(), libc::F_GETFL);
            if flags < 0
                || libc::fcntl(
                    read_end.as_raw_fd(),
                    libc::F_SETFL,
                    flags | libc::O_NONBLOCK,
                ) < 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        let capture = Arc::new(LogCapture {
            shared: Arc::clone(&shared),
            reader: Mutex::new(None),
            shutdown: Arc::clone(&shutdown),
            writer_opened: Arc::clone(&writer_opened),
        });
        let handle = std::thread::Builder::new()
            .name(format!("fleetr-log-{id}"))
            .spawn(move || reader_loop(read_end, shared, shutdown, writer_opened))?;
        *capture.reader.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
        Ok(capture)
    }

    /// Mark the FIFO writer as opened (see `writer_opened`).
    pub(crate) fn writer_opened(&self) {
        self.writer_opened.store(true, Ordering::SeqCst);
    }

    /// Drain undrained output; see [`LogFile::drain`]. Safe to call
    /// while the container runs and the reader appends.
    pub(crate) fn drain(&self) -> io::Result<Vec<u8>> {
        self.shared
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
    }

    /// Shut the reader down and join it, flushing whatever is still
    /// buffered in the FIFO into the log file first. Idempotent:
    /// later calls are no-ops. Callers kill/stop the container
    /// first; the final flush is bounded so a writer that somehow
    /// stays open cannot hang the join.
    pub(crate) fn finish(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let handle = self.reader.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(handle) = handle {
            let _ = handle.join();
        }
    }
}

/// Drain `read_end` into `shared` until EOF (writer gone, after it
/// was seen) or shutdown. Append failures drop the chunk and keep
/// draining: a full disk must not block the container on a full
/// pipe, and the next chunk retries (a drain in between may have
/// freed space).
fn reader_loop(
    read_end: OwnedFd,
    shared: Arc<Mutex<LogFile>>,
    shutdown: Arc<AtomicBool>,
    writer_opened: Arc<AtomicBool>,
) {
    let mut file = File::from(read_end);
    let mut seen_data = false;
    let mut warned = false;
    let mut buf = vec![0u8; READ_CHUNK];
    let append = |chunk: &[u8], warned: &mut bool| {
        let result = shared
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .append(chunk);
        if let Err(e) = result {
            if !*warned {
                eprintln!("fleetr-runtime: log capture append failed, dropping output: {e}");
                *warned = true;
            }
        }
    };
    loop {
        if shutdown.load(Ordering::SeqCst) {
            // Final flush: take whatever is already buffered, bounded
            // so a still-open writer cannot keep us here forever.
            for _ in 0..1024 {
                match file.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => append(&buf[..n], &mut warned),
                    Err(_) => break,
                }
            }
            return;
        }
        let mut pfd = libc::pollfd {
            fd: file.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: syscall boundary; `pfd` is a live stack buffer.
        let rc = unsafe { libc::poll(&mut pfd, 1, POLL_TIMEOUT_MS) };
        if rc < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            std::thread::sleep(Duration::from_millis(10));
            continue;
        }
        if rc == 0 {
            continue;
        }
        if pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) == 0 {
            continue;
        }
        match file.read(&mut buf) {
            Ok(0) => {
                // EOF. Before the writer is known to have opened,
                // this is just "no writer yet" on a FIFO.
                if seen_data || writer_opened.load(Ordering::SeqCst) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(n) => {
                seen_data = true;
                append(&buf[..n], &mut warned);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                // POLLHUP with nothing buffered: same EOF question
                // as a zero read.
                if seen_data || writer_opened.load(Ordering::SeqCst) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => {
                if !warned {
                    eprintln!("fleetr-runtime: log capture read failed: {e}");
                    warned = true;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

/// Create the FIFO at `path` (mode 0600 subject to umask) if needed
/// and open its read end nonblocking. An existing FIFO is reused
/// (adoption); anything else at the path is an error, never removed.
pub(crate) fn open_fifo_read_end(path: &Path) -> io::Result<OwnedFd> {
    use std::os::unix::fs::FileTypeExt;
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_fifo() => {}
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} exists and is not a FIFO", path.display()),
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let cpath = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            // SAFETY: syscall boundary; `cpath` is a live
            // NUL-terminated string.
            if unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Err(e) => return Err(e),
    }
    let cpath = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    // SAFETY: syscall boundary; `cpath` is a live NUL-terminated
    // string. O_NONBLOCK so opening a FIFO with no writer yet (or a
    // dead one) never blocks the caller.
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: open returned a fresh fd that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU64;

    fn temp_log(name: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "fleetr-runtime-log-{name}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("log")
    }

    fn pipe_pair() -> (OwnedFd, File) {
        let mut fds = [0; 2];
        // SAFETY: syscall boundary; `fds` is a valid 2-int buffer.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        // SAFETY: pipe2 returned two fresh fds that nothing else owns.
        unsafe { (OwnedFd::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) }
    }

    fn line(i: usize) -> String {
        format!("line-{i:06}\n")
    }

    /// fleetr-runtime#67: output written continuously while drains
    /// run is returned exactly once, in order -- the copytruncate
    /// race (bytes landing between a drain's read and its truncate
    /// being lost, or re-read) cannot happen because reader appends
    /// and drains share one lock and one offset.
    #[test]
    fn continuous_writer_drains_never_lose_or_duplicate() {
        let log = temp_log("continuous");
        let (read_end, mut writer) = pipe_pair();
        let capture = LogCapture::spawn(
            "continuous",
            read_end,
            &log,
            1 << 20,
            Arc::new(AtomicBool::new(true)),
        )
        .unwrap();
        const LINES: usize = 20_000;
        let writer_thread = std::thread::spawn(move || {
            for i in 0..LINES {
                writer.write_all(line(i).as_bytes()).unwrap();
            }
            // Dropping the writer is the container exiting.
        });
        let mut got = Vec::new();
        while !writer_thread.is_finished() {
            got.extend(capture.drain().unwrap());
            std::thread::yield_now();
        }
        writer_thread.join().unwrap();
        capture.finish();
        got.extend(capture.drain().unwrap());
        assert!(capture.drain().unwrap().is_empty(), "drained twice");
        let expected: String = (0..LINES).map(line).collect();
        assert_eq!(String::from_utf8(got).unwrap(), expected);
        let _ = std::fs::remove_dir_all(log.parent().unwrap());
    }

    /// fleetr-runtime#67: sustained output with no drains keeps the
    /// log file at or under the cap, retaining the newest output.
    #[test]
    fn log_file_stays_bounded_under_sustained_output() {
        let log = temp_log("bounded");
        let (read_end, mut writer) = pipe_pair();
        // Larger than one reader chunk, so the compaction path
        // (not just the oversized-chunk rewrite) is exercised.
        let cap = 64 * 1024;
        let capture = LogCapture::spawn(
            "bounded",
            read_end,
            &log,
            cap,
            Arc::new(AtomicBool::new(true)),
        )
        .unwrap();
        const LINES: usize = 10_000;
        let writer_thread = std::thread::spawn(move || {
            for i in 0..LINES {
                writer.write_all(line(i).as_bytes()).unwrap();
            }
        });
        writer_thread.join().unwrap();
        capture.finish();
        let size = std::fs::metadata(&log).unwrap().len();
        assert!(size <= cap, "log file is {size} bytes, cap {cap}");
        let drained = String::from_utf8(capture.drain().unwrap()).unwrap();
        assert!(drained.len() as u64 <= cap);
        assert!(
            drained.ends_with(&line(LINES - 1)),
            "newest output retained, tail: {:?}",
            &drained[drained.len().saturating_sub(64)..]
        );
        // Compaction drops whole oldest bytes, never invents or
        // repeats: every retained line is a suffix of the sequence.
        let first: usize = drained
            .lines()
            .next()
            .and_then(|l| l.strip_prefix("line-"))
            .and_then(|n| n.parse().ok())
            .unwrap_or(0);
        let expected: String = (first..LINES).map(line).collect();
        assert!(
            expected.ends_with(&drained),
            "retained output is an exact suffix"
        );
        let _ = std::fs::remove_dir_all(log.parent().unwrap());
    }

    /// fleetr-runtime#67: finishing (container stop) joins the
    /// reader and flushes output still buffered in the pipe, even
    /// when the writer is still open at shutdown.
    #[test]
    fn finish_joins_reader_and_flushes_buffered_output() {
        let log = temp_log("flush");
        let (read_end, mut writer) = pipe_pair();
        let capture = LogCapture::spawn(
            "flush",
            read_end,
            &log,
            1 << 20,
            Arc::new(AtomicBool::new(true)),
        )
        .unwrap();
        writer.write_all(b"buffered\n").unwrap();
        // Writer stays open: finish must not wait for EOF.
        capture.finish();
        assert_eq!(capture.drain().unwrap(), b"buffered\n");
        // Idempotent, and the thread is gone (a second finish is a
        // no-op rather than a second join).
        capture.finish();
        drop(writer);
        let _ = std::fs::remove_dir_all(log.parent().unwrap());
    }

    /// A single chunk larger than the cap keeps only its tail.
    #[test]
    fn oversized_chunk_keeps_only_its_tail() {
        let log = temp_log("oversized");
        let mut file = LogFile::open(&log, 4096).unwrap();
        file.append(b"old\n").unwrap();
        let big: Vec<u8> = (0..10_000u32).map(|i| b'a' + (i % 26) as u8).collect();
        file.append(&big).unwrap();
        assert_eq!(std::fs::metadata(&log).unwrap().len(), 4096);
        assert_eq!(file.drain().unwrap(), big[big.len() - 4096..]);
        let _ = std::fs::remove_dir_all(log.parent().unwrap());
    }

    /// A fresh capture whose writer has not opened yet must not
    /// mistake the FIFO's initial EOF for the writer having exited:
    /// output written after `writer_opened` is still captured.
    #[test]
    fn reader_waits_for_writer_to_open() {
        let log = temp_log("await-writer");
        let fifo = log.parent().unwrap().join("log.fifo");
        let read_end = open_fifo_read_end(&fifo).unwrap();
        let opened = Arc::new(AtomicBool::new(false));
        let capture =
            LogCapture::spawn("await", read_end, &log, 1 << 20, Arc::clone(&opened)).unwrap();
        // Give the reader several poll cycles with no writer.
        std::thread::sleep(Duration::from_millis(200));
        let mut writer = std::fs::OpenOptions::new().write(true).open(&fifo).unwrap();
        opened.store(true, Ordering::SeqCst);
        writer.write_all(b"hello\n").unwrap();
        drop(writer);
        capture.finish();
        assert_eq!(capture.drain().unwrap(), b"hello\n");
        let _ = std::fs::remove_dir_all(log.parent().unwrap());
    }
}
