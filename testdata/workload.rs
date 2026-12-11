//! Static test workload: prints its address, answers every TCP connection
//! with "ok\n", and exits 0 on SIGTERM (a handler is needed because pid 1 in
//! a PID namespace ignores default-action signals). Usage: `w [port]`.
//! Built by tests with `rustc -C target-feature=+crt-static`, std only.

use std::io::Write;
use std::net::TcpListener;

extern "C" {
    fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
    fn _exit(code: i32) -> !;
}

const SIGTERM: i32 = 15;

extern "C" fn on_term(_: i32) {
    // SAFETY: _exit is async-signal-safe and takes no pointers.
    unsafe { _exit(0) }
}

fn main() {
    // SAFETY: installs a handler that only calls the async-signal-safe _exit.
    unsafe { signal(SIGTERM, on_term) };
    let port = std::env::args().nth(1).unwrap_or_else(|| "8080".into());
    let listener = TcpListener::bind(format!("0.0.0.0:{port}")).expect("bind");
    println!("listening on {}", listener.local_addr().unwrap());
    for conn in listener.incoming() {
        if let Ok(mut c) = conn {
            let _ = c.write_all(b"ok\n");
        }
    }
}
