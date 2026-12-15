//! SPSC relay ping-pong microbench: one producer and one consumer on
//! separate threads with ring occupancy held near zero, so the two sides
//! touch adjacent slots. Prints a checksum and elapsed time; cache counters
//! come from `perf stat -e cache-misses,instructions`.
//!
//! Run: `cargo run --release --example relay_pingpong`

use std::time::Instant;

use uring_kit::relay::channel;

fn main() {
    const MESSAGES: u64 = 5_000_000;
    let (tx, rx) = channel::<u64, 2>();
    let start = Instant::now();
    let sum = std::thread::scope(|scope| {
        scope.spawn(move || {
            for i in 0..MESSAGES {
                while tx.send(i).is_err() {
                    std::hint::spin_loop();
                }
            }
        });
        let mut sum = 0u64;
        for _ in 0..MESSAGES {
            loop {
                if let Some(value) = rx.recv() {
                    sum = sum.wrapping_add(value);
                    break;
                }
                std::hint::spin_loop();
            }
        }
        sum
    });
    println!("sum={sum} elapsed={:?}", start.elapsed());
}
