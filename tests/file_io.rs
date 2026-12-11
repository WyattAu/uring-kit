//! Positional file IO through the Engine contract.
use std::io::Write;
use std::os::fd::AsRawFd;
use std::time::Duration;

use uring_kit::engine::Engine;
use uring_kit::token::{Op, Token};
use uring_kit::{BufferPool, Poll, UringEngine};

fn drain(engine: &mut UringEngine, out: &mut Vec<uring_kit::Cqe>) {
    loop {
        engine
            .poll(Some(Duration::from_millis(500)), out)
            .expect("poll");
        if !out.is_empty() {
            return;
        }
    }
}

#[test]
fn positional_write_then_read() {
    let mut pool = BufferPool::new(4, 4096).expect("pool");
    let mut engine = UringEngine::new(32, Some(&pool), false).expect("ring");

    let path = std::env::temp_dir().join(format!("uring-kit-file-io-{}", std::process::id()));
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(&path)
        .expect("temp file");
    let fd = file.as_raw_fd();

    let payload = b"positional file IO";
    pool.slot_mut(0)
        .get_mut(..payload.len())
        .expect("slot range")
        .copy_from_slice(payload);
    let wtok = Token::new(Op::Write, 0, 0, 0);
    assert!(matches!(
        engine
            .write_at(wtok, fd, 0, payload.len(), 64)
            .expect("write_at"),
        Poll::Pending
    ));
    let mut out = Vec::new();
    drain(&mut engine, &mut out);
    assert_eq!(
        out.first()
            .expect("write cqe")
            .result
            .as_ref()
            .copied()
            .expect("ok"),
        payload.len() as u32
    );
    out.clear();

    let rtok = Token::new(Op::Read, 1, 1, 0);
    assert!(matches!(
        engine.read_at(rtok, fd, 1, 64).expect("read_at"),
        Poll::Pending
    ));
    drain(&mut engine, &mut out);
    assert_eq!(
        out.first()
            .expect("read cqe")
            .result
            .as_ref()
            .copied()
            .expect("ok"),
        payload.len() as u32
    );
    assert_eq!(pool.slot(1).get(..payload.len()), Some(payload.as_slice()));

    file.flush().expect("flush");
    let _ = std::fs::remove_file(&path);
}
