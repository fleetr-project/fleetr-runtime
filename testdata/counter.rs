//! Stateful test workload for the CRIU checkpoint/restore PoC
//! (fleetr-runtime#40): keeps a counter only in memory, appends each
//! value to the file named by argv[1] every 50 ms. A restart starts
//! again at 1; a checkpoint/restore continues the sequence, which is
//! exactly what tests/checkpoint.rs asserts. Built by the test with
//! plain `rustc`, std only.

use std::io::Write;

fn main() {
    let path = std::env::args().nth(1).expect("usage: counter <state-file>");
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .expect("open state file");
    let mut count: u64 = 0;
    loop {
        count += 1;
        writeln!(file, "{count}").expect("write count");
        file.flush().expect("flush count");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}
