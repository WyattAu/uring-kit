//! The engine abstraction — a completion-based transport seam.
//!
//! In vane this trait had two backends (`io_uring` and an epoll emulation);
//! the epoll/mio backend stayed behind as vane-specific runtime policy.
//! uring-kit ships the `io_uring` implementation ([`UringEngine`]) and keeps
//! the trait as the seam consumers use to fake the transport in tests —
//! and as the stable dispatch surface vane's migration will program
//! against.
//!
//! Dispatch pattern (extracted from vane `IO-01`..`IO-05`):
//!
//! 1. submit ops with [`Token`]s (completion routing),
//! 2. drive the ring with [`UringEngine::poll`](crate::uring::UringEngine::poll),
//! 3. match CQEs by token and re-arm persistent state (accept re-arms
//!    after every connection; readiness polls are multishot and re-arm
//!    themselves).

use std::io;
use std::net::SocketAddr;
use std::os::fd::RawFd;
use std::time::Duration;

use crate::token::Token;

/// Result of an engine operation that may complete inline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Poll {
    /// Completed immediately with the given byte/fd count.
    Done(u32),
    /// Queued; completion will arrive as a CQE with the same token.
    Pending,
}

/// A completion event.
#[derive(Debug)]
pub struct Cqe {
    /// Token submitted with the operation.
    pub token: Token,
    /// Kernel result: bytes transferred, new fd (accept), or 0.
    pub result: io::Result<u32>,
}

/// Transport engine — owned and driven by a single thread.
pub trait Engine {
    /// Backend name for diagnostics.
    #[must_use]
    fn kind(&self) -> &'static str;

    /// Registers a nonblocking listening socket for accept readiness.
    ///
    /// # Errors
    /// Backend registration failure.
    fn add_listener(&mut self, fd: RawFd, token: Token) -> io::Result<()>;

    /// Registers a connected socket for readiness tracking.
    ///
    /// # Errors
    /// Backend registration failure.
    fn add_stream(&mut self, fd: RawFd, token: Token) -> io::Result<()>;

    /// Registers `fd` into direct-descriptor `slot` and closes the
    /// process fd (the kernel's registered table keeps the only
    /// reference). All subsequent ops for this connection target the
    /// slot; the fd value is invalid afterwards. Only live when the
    /// engine was built with `registered_files` — check
    /// [`Engine::direct_files`].
    ///
    /// # Errors
    /// Registration failure (table full / kernel unsupported).
    fn register_conn(&mut self, slot: u32, fd: RawFd) -> io::Result<()>;

    /// Whether direct-descriptor mode is live (ops interpret fd args
    /// as registered-slot indices).
    fn direct_files(&self) -> bool;

    /// The registered-files table size in direct mode (the connection
    /// capacity ceiling); 0 in normal-fd mode.
    fn file_table_size(&self) -> u32;

    /// Whether the accept path allocates slots (the accept CQE's result
    /// is the direct descriptor — register_conn is never called).
    fn accept_allocates(&self) -> bool;

    /// Queues one registered-buffer read into pool `slot`. The completion
    /// yields bytes read; `0` means EOF.
    ///
    /// # Errors
    /// Submission failure (not `EAGAIN` — that becomes `Pending`).
    fn read(&mut self, token: Token, fd: RawFd, slot: u32) -> io::Result<Poll>;

    /// Queues a write of `slot[0..len]`, resuming from a prior partial
    /// write at `offset`.
    ///
    /// # Errors
    /// Submission failure (not `EAGAIN`).
    fn write(
        &mut self,
        token: Token,
        fd: RawFd,
        slot: u32,
        len: usize,
        offset: usize,
    ) -> io::Result<Poll>;

    /// Queues a vectored read into caller-owned iovecs. The iovec array is
    /// moved into engine storage for the op lifetime; the *buffers* behind
    /// it must remain valid until the token's CQE is consumed (crate-level
    /// ownership contract).
    ///
    /// # Errors
    /// Submission failure (not `EAGAIN`).
    fn read_vectored(
        &mut self,
        token: Token,
        fd: RawFd,
        iovs: Box<[libc::iovec]>,
    ) -> io::Result<Poll>;

    /// Queues a vectored write from caller-owned iovecs (same lifetime
    /// contract as [`Engine::read_vectored`]).
    ///
    /// # Partial writes
    ///
    /// The CQE result is the number of bytes **written**, which may be
    /// less than the total iovec length — short writes are normal under
    /// socket-buffer backpressure, not an error. The caller must track
    /// progress (bytes consumed per iovec) and resubmit the remainder
    /// with the same buffer contents until the CQE reports the full
    /// length. Advancing per-connection queues past the frame on any
    /// successful CQE silently truncates responses; only pop buffered
    /// state once the written count covers it.
    ///
    /// # Errors
    /// Submission failure (not `EAGAIN`).
    fn write_vectored(
        &mut self,
        token: Token,
        fd: RawFd,
        iovs: Box<[libc::iovec]>,
    ) -> io::Result<Poll>;

    /// Queues `close(2)` of `fd`; the completion reports `Ok(0)`. The fd
    /// must not be reused until the CQE is consumed.
    ///
    /// # Errors
    /// Submission failure.
    fn close(&mut self, token: Token, fd: RawFd) -> io::Result<Poll>;

    /// Starts a nonblocking `connect(2)`; the completion is a CQE where
    /// `result == Ok(0)` means established.
    ///
    /// # Errors
    /// Socket creation or connect submission failure.
    fn connect(&mut self, token: Token, addr: SocketAddr) -> io::Result<(RawFd, Poll)>;

    /// Starts a nonblocking Unix-domain `connect(2)` to `path`.
    ///
    /// # Errors
    /// Socket creation or connect submission failure.
    fn connect_unix(&mut self, token: Token, path: &std::path::Path) -> io::Result<(RawFd, Poll)>;

    /// Attempts an accept on a registered listener; `Ok(Some(..))`
    /// completes inline, `Ok(None)` waits for the connection to materialize
    /// (exactly one accept SQE is outstanding per listener at all times).
    ///
    /// # Errors
    /// Fatal (non-`EAGAIN`) accept error.
    fn accept(&mut self, lfd: RawFd, ltoken: Token) -> io::Result<Option<(RawFd, SocketAddr)>>;

    /// Starts a bidirectional zero-copy splice pump between two streams.
    /// Completions on either token report bytes moved; `Ok(0)` signals EOF
    /// for that direction.
    ///
    /// # Errors
    /// Submission failure.
    fn splice_pump(&mut self, a: Token, afd: RawFd, b: Token, bfd: RawFd) -> io::Result<()>;

    /// Queues a positional read of pool `slot` at `file_offset`.
    ///
    /// Readiness engines cannot express positional IO on regular files
    /// (always "ready", would block the thread): the default is
    /// `Unsupported`, overridden by completion engines.
    ///
    /// # Errors
    /// Submission failure, or [`std::io::ErrorKind::Unsupported`].
    fn read_at(
        &mut self,
        _token: Token,
        _fd: RawFd,
        _slot: u32,
        _file_offset: u64,
    ) -> io::Result<Poll> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "positional reads unsupported by this engine",
        ))
    }

    /// Queues a positional write of `slot[0..len]` at `file_offset`.
    /// Same portability contract as [`Engine::read_at`].
    ///
    /// # Errors
    /// Submission failure, or [`std::io::ErrorKind::Unsupported`].
    fn write_at(
        &mut self,
        _token: Token,
        _fd: RawFd,
        _slot: u32,
        _len: usize,
        _file_offset: u64,
    ) -> io::Result<Poll> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "positional writes unsupported by this engine",
        ))
    }

    /// Adjusts readiness interest for `fd` (events are epoll-style bits:
    /// `EPOLLIN`/`EPOLLOUT`). Completion engines track no interest and
    /// accept this as a no-op; readiness engines re-register.
    ///
    /// # Errors
    /// Backend registration failure.
    fn watch(&mut self, _fd: RawFd, _token: Token, _events: u32) -> io::Result<()> {
        Ok(())
    }

    /// Drops readiness tracking for `fd` (readiness engines only;
    /// completion engines accept it as a no-op).
    ///
    /// # Errors
    /// Backend deregistration failure.
    fn unwatch(&mut self, _fd: RawFd, _token: Token) -> io::Result<()> {
        Ok(())
    }

    /// Removes a descriptor's tracked state (before the caller closes it).
    fn remove(&mut self, fd: RawFd);

    /// Drives the backend, filling `out` with completions. Blocks up to
    /// `timeout` (or indefinitely when `None`).
    ///
    /// # Errors
    /// Event-loop failure (unrecoverable; the owner should tear down).
    fn poll(&mut self, timeout: Option<Duration>, out: &mut Vec<Cqe>) -> io::Result<()>;

    /// Pops the peer address of an accepted connection reported by an
    /// accept completion.
    fn take_accepted(&mut self, fd: RawFd) -> Option<SocketAddr>;
}
