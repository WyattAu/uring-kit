# Requirements: uring-kit

## IO lane

Declared per the io-lanes contract (2026-12-13). Lanes: `native-only`,
`io_uring`, `both` (IO behind a trait), `wasm` (pure logic, stdio, clock, fs).

| Crate | Lane | Reason |
|-------|------|--------|
| uring-kit | io_uring | Linux io_uring FFI substrate; the `Engine` trait carries a mio readiness engine for non-Linux, and wasm is not a target (no fds). |
