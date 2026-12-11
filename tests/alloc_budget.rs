//! Allocation budget for buffer pool acquire/release
//! (measurement standard MS-4, audit 2026-12-09 wave 2).
//!
//! Installs alloc-kit's counting allocator and enforces the committed
//! `tests/alloc.budget` ceiling. The pool pre-allocates every slot at
//! construction; `take`/`release` only move indices on the LIFO free
//! list, so the steady-state hot path must not allocate. Pure in-memory
//! path: no ring, no syscalls.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use alloc_kit::{load_budget_file, reset, snapshot, Budget};
use uring_kit::BufferPool;

#[global_allocator]
static TRACKING: alloc_kit::Tracking = alloc_kit::Tracking;

/// Slots in the measured pool.
const CAPACITY: usize = 64;
/// Bytes per slot.
const SLOT_SIZE: usize = 4096;
/// Acquire/release cycles inside the measured window.
const CYCLES: usize = 1_000;

fn budget(name: &str) -> Budget {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/alloc.budget");
    load_budget_file(&path)
        .expect("tests/alloc.budget parses")
        .into_iter()
        .find_map(|(n, b)| (n == name).then_some(b))
        .expect("budget entry exists")
}

#[test]
fn buffer_pool_take_release_alloc_budget() {
    let mut pool = BufferPool::new(CAPACITY, SLOT_SIZE).expect("non-zero pool");

    reset();
    for _ in 0..CYCLES {
        let slot = pool.take().expect("pool starts full");
        std::hint::black_box(pool.slot(slot));
        pool.release(slot);
    }
    let measured = snapshot();

    println!(
        "MEASURED buffer-pool-take-release: allocs={} live_bytes={}",
        measured.total_allocs, measured.live_bytes
    );
    budget("buffer-pool-take-release")
        .check("buffer-pool-take-release", measured)
        .expect("buffer-pool-take-release within budget");
}
