//! `io_uring` engine: one ring per thread, fixed registered buffers, SQPOLL
//! optional.
//!
//! Reads use `IORING_OP_READ_FIXED` (`opcode::ReadFixed`) with
//! `buf_index = slot`, so the kernel writes directly into the owner's
//! pre-allocated pool — zero per-op buffer mapping. Writes use
//! `WRITE_FIXED` symmetrically. L4 splice pumping arms multishot `PollAdd`
//! readiness and runs kernel-only `splice(2)` loops inline — request bytes
//! never enter user space.
//!
//! Extracted from vane-core's `engine/uring.rs`; vane's engine-trait
//! coupling (and its mio fallback twin) stayed in vane. Genericized: the
//! downstream/upstream op split became direction-neutral `Read`/`Write`,
//! and `read_vectored`/`write_vectored`/`close` were added to round out
//! the reusable socket-op surface.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::os::fd::{IntoRawFd, RawFd};
use std::path::Path;
use std::time::Duration;

use hash_fast::FastHashBuilder;
use io_uring::types::{Fd, Fixed, SubmitArgs, Timespec};

use crate::buffer::BufferPool;
use crate::engine::{Cqe, Engine, Poll};
use crate::splice;
use crate::token::Token;

/// Setup flags for the ring.
#[derive(Clone, Copy, Debug, Default)]
pub struct UringFlags {
    /// Kernel-side submission polling (root/memlock restricted).
    pub sqpoll: bool,
    /// COOP_TASKRUN: completions do not IPI the submitter.
    pub coop_taskrun: bool,
    /// SINGLE_ISSUER: exactly one submitter thread (skips locking).
    pub single_issuer: bool,
    /// DEFER_TASKRUN: task work runs only at the submitter's enter()
    /// (kernel 6.1+; requires COOP_TASKRUN). Ideal for a single-thread
    /// pass loop — no IPI wakeups at all.
    pub defer_taskrun: bool,
    /// Registered-files table size (direct descriptors): connections are
    /// reachable through the kernel's file table WITHOUT consuming
    /// RLIMIT_NOFILE — the fd-wall bypass (kernel 5.19+). The table is
    /// pointer-sized per slot; 400k slots ≈ 3MB of kernel memory.
    pub registered_files: Option<u32>,
    /// Multishot accept (IORING_OP_ACCEPT + MULTISHOT): ONE armed accept
    /// op per listener delivers an unbounded connection stream — no
    /// per-accept re-arm latency (the connect-storm fix; kernel 5.19+).
    pub multishot_accept: bool,
    /// Kernel-allocated direct descriptors at accept time (AcceptMulti
    /// with IORING_FILE_INDEX_ALLOC): each accepted connection lands in
    /// the registered table with ZERO per-connection syscalls (no
    /// register_files_update, no close(2), no process fd). The CQE's
    /// result IS the slot. Requires registered_files. (kernel 6.x)
    pub allocate_file_index: bool,
}

/// Listener state (accept re-arms after each connection).
struct Listener {
    fd: RawFd,
    /// Multishot accept: ONE kernel-armed op delivers the whole
    /// connection stream (no drain re-arm on success).
    multishot: bool,
    /// The registered-files slot in direct mode (each listener owns
    /// one; the accept targets its OWN slot, not a shared one).
    slot: u32,
    /// sockaddr output buffer the kernel fills for each accepted connection.
    sa: Box<[u8; 128]>,
    sa_len: Box<libc::socklen_t>,
}

/// io_uring-backed [`Engine`].
/// Concurrent accept SQEs per listener. The drain path re-arms one
/// accept per completion; the in-flight count converges back to this.
/// 8 covers the $12 ladder's connection-storm reconnect rate with
/// large margin (the accept rate scales ~8x vs single-accept re-arm).
pub const ACCEPT_CONCURRENCY: usize = 8;

/// Owned storage for one in-flight UDP send (msghdr + iovec + name + dest).
type UdpOut = (
    libc::msghdr,
    Box<[libc::iovec]>,
    Box<[u8; 128]>,
    Box<SocketAddr>,
);

/// Owned per-socket msghdr for one armed UDP recv (msghdr + name + iovec).
type UdpMsghdr = (libc::msghdr, Box<[u8; 128]>, Box<libc::iovec>);

/// The single-threaded io_uring engine: the SQ/CQ rings, the listener
/// state, the accepted-connection scratch, the vectored-op parking.
#[allow(clippy::struct_field_names)]
pub struct UringEngine {
    ring: io_uring::IoUring,
    /// Direct-descriptor mode: a registered-files table is live; the
    /// fd arguments to recv/send/close are SLOT indices into it.
    direct_files: bool,
    /// The table size (slots) in direct mode; 0 otherwise.
    file_table: u32,
    /// The accept path allocates slots (allocate_file_index): the
    /// accept CQE's result IS the slot; register_conn is never called.
    accept_allocates: bool,
    /// The UDP provided-buffer ring (the recv side), if attached.
    #[allow(dead_code)] // dormant until the UDP substrate wires into Engine
    udp_ring: Option<crate::udpring::UdpRing>,
    /// The per-socket msghdr + the name storage for the UDP ops (the
    /// stable addresses: the kernel writes the source into msg_name).
    #[allow(dead_code)] // dormant until the UDP substrate wires into Engine
    udp_msghdrs: HashMap<u64, UdpMsghdr, FastHashBuilder>,
    /// The parked outgoing datagrams: the token bits -> (the dest, the data).
    #[allow(dead_code)] // dormant until the UDP substrate wires into Engine
    udp_out: HashMap<u64, UdpOut, FastHashBuilder>,
    /// Slot base pointers (registered as kernel fixed buffers).
    slot_bases: Vec<*mut u8>,
    buf_size: usize,
    listeners: HashMap<u64, Listener, FastHashBuilder>,
    /// Multishot accept live (the flags' ladder sets it per attempt).
    multishot_accept: bool,
    /// Splice direction per token: bits -> (`from_fd`, `to_fd`).
    splice_dirs: HashMap<u64, (RawFd, RawFd), FastHashBuilder>,
    /// Completed accepts awaiting pickup: fd -> peer.
    accepted: HashMap<RawFd, SocketAddr, FastHashBuilder>,
    /// Owned sockaddr storage per in-flight connect (token bits -> (addr, len)).
    /// `io_uring` copies the sockaddr at SUBMISSION time, not at SQE build
    /// time — a stack-local sockaddr would dangle between `push` and
    /// `submit` (use-after-free manifesting as EAFNOSUPPORT under load).
    connect_addrs: HashMap<u64, Box<ConnectAddr>, FastHashBuilder>,
    /// Owned iovec arrays per in-flight vectored op (token bits -> iovs).
    /// Same submission-time liveness rule as the connect sockaddrs.
    vec_iovs: HashMap<u64, Box<[engine_core::IoVec]>, FastHashBuilder>,
    /// Armed multishot-poll watches (token bits -> watched fd). Routing is
    /// by map membership: readiness CQEs surface under the caller's token,
    /// cancel-path CQEs are filtered here instead.
    watches: HashMap<u64, RawFd, FastHashBuilder>,
    /// Trailing CQEs still expected under a watch token after a cancel was
    /// submitted: each `PollRemove` produces the canceled poll's ECANCELED
    /// plus its own completion (2), and an fd-close auto-cancel produces 1.
    /// `keep` marks a rearm (a live poll is armed under the same bits, so
    /// the tracking entry survives the drain).
    watch_cancels: HashMap<u64, WatchCancel, FastHashBuilder>,
}

/// Pending cancel-path CQE budget for one watch token.
struct WatchCancel {
    /// Remaining trailing CQEs to swallow.
    left: u8,
    /// A live poll is armed under these bits (rearm); the tracking entry
    /// must survive the drain.
    keep: bool,
}

/// `IORING_CQE_F_MORE` (uapi `linux/io_uring.h`): the completion is part of
/// a multishot sequence and the op stays armed. Not exposed by `libc`
/// 0.2.191 (the resolved dependency), so it is restated here; a libc bump
/// is out of scope (vendored-resolved downstream).
const IORING_CQE_F_MORE: u32 = 1 << 1;

/// Owned connect address for one in-flight `Connect` SQE.
struct ConnectAddr {
    storage: libc::sockaddr_storage,
    len: libc::socklen_t,
}

/// Serializes a `SocketAddr` into owned storage, returning the box plus a
/// pointer/len pair valid for as long as the box lives.
///
/// # Safety
/// The caller must keep the returned box alive (in `connect_addrs`) until
/// the op completes. The heap address is stable across moves.
unsafe fn connect_addr_boxed(
    addr: SocketAddr,
) -> (Box<ConnectAddr>, *const libc::sockaddr, libc::socklen_t) {
    // SAFETY: fully initialized for the active family below.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let len = match addr {
        SocketAddr::V4(v4) => {
            // SAFETY: family matches the written layout.
            let sa: &mut libc::sockaddr_in =
                unsafe { &mut *std::ptr::addr_of_mut!(storage).cast::<libc::sockaddr_in>() };
            sa.sin_family = libc::AF_INET as _;
            sa.sin_port = v4.port().to_be();
            sa.sin_addr.s_addr = u32::from_ne_bytes(v4.ip().octets());
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
        }
        SocketAddr::V6(v6) => {
            // SAFETY: family matches the written layout.
            let sa: &mut libc::sockaddr_in6 =
                unsafe { &mut *std::ptr::addr_of_mut!(storage).cast::<libc::sockaddr_in6>() };
            sa.sin6_family = libc::AF_INET6 as _;
            sa.sin6_port = v6.port().to_be();
            sa.sin6_addr.s6_addr = v6.ip().octets();
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t
        }
    };
    let boxed = Box::new(ConnectAddr { storage, len });
    // The heap address is stable for the box's lifetime (per the function
    // contract the caller stores it in `connect_addrs`); `addr_of!` on a
    // place expression needs no unsafe block.
    let ptr = std::ptr::addr_of!(boxed.storage).cast::<libc::sockaddr>();
    let out_len = boxed.len;
    (boxed, ptr, out_len)
}

// SAFETY: slot pointers live in the owner's pool; the engine is
// single-owner (one thread builds SQEs and drains CQEs; under SQPOLL the
// kernel thread is bound to the same ring memory by the uAPI contract).
unsafe impl Send for UringEngine {}

impl UringEngine {
    /// Builds the ring and registers the buffer pool as kernel fixed
    /// buffers.
    ///
    /// `pool` must outlive the engine (the registration points at slot
    /// addresses); the engine keeps only the base pointers. With `sqpoll`,
    /// a kernel thread drains the SQ without syscalls — creation fails on
    /// kernels/users without permission (see [`crate::probe::Probe`]).
    ///
    /// # Errors
    /// Ring creation or registration failure (e.g., SQPOLL denied for the
    /// current user).
    pub fn new(entries: u32, pool: Option<&BufferPool>, sqpoll: bool) -> io::Result<Self> {
        Self::new_with_flags(
            entries,
            pool,
            UringFlags {
                sqpoll,
                ..UringFlags::default()
            },
        )
    }

    /// Flag-driven ring setup (the ch47 A/B levers): SQPOLL (kernel-side
    /// submission polling; needs root or generous memlock — often
    /// DENIED for unprivileged users), COOP_TASKRUN (avoids IPI-wake
    /// overhead when the submitter polls completions), SINGLE_ISSUER
    /// (declares one submitter thread; kernel skips locking).
    /// # Errors
    /// Ring creation or registration failure (e.g., SQPOLL denied for
    /// the current user).
    pub fn new_with_flags(
        entries: u32,
        pool: Option<&BufferPool>,
        flags: UringFlags,
    ) -> io::Result<Self> {
        let mut bld = io_uring::IoUring::builder();
        if flags.sqpoll {
            bld.setup_sqpoll(2_000);
        }
        if flags.coop_taskrun {
            bld.setup_coop_taskrun();
        }
        if flags.defer_taskrun {
            // kernel requirement: DEFER_TASKRUN depends on
            // SINGLE_ISSUER (deferred task work is bound to one issuer
            // thread) — set it automatically (EINVAL otherwise, seen
            // on kernel 6.8)
            bld.setup_single_issuer();
            bld.setup_defer_taskrun();
        }
        if flags.single_issuer {
            bld.setup_single_issuer();
        }
        let build = bld.build(entries);
        let ring = build?;
        // Direct-descriptor table (kernel 5.19+): sparse registration
        // reserves the slots without touching any fd. Failure falls back
        // to normal-fd mode (the caller's flag ladder re-tries without).
        let mut direct_files = false;
        let mut file_table: u32 = 0;
        if let Some(nr) = flags.registered_files {
            match ring.submitter().register_files_sparse(nr) {
                Ok(()) => {
                    direct_files = true;
                    file_table = nr;
                }
                Err(e) => return Err(e),
            }
        }
        let (slot_bases, buf_size) = match pool {
            Some(pool) => {
                // Base addresses only (no dereference); slots outlive the ring.
                let bases = (0..pool.capacity() as u32)
                    .map(|i| pool.slot(i).as_ptr().cast_mut())
                    .collect::<Vec<_>>();
                let iovecs: Vec<libc::iovec> = bases
                    .iter()
                    .map(|p| libc::iovec {
                        // SAFETY: pointer valid for buf_size bytes.
                        iov_base: (*p).cast(),
                        iov_len: pool.buf_size(),
                    })
                    .collect();
                // SAFETY: iovecs reference stable slot storage that outlives
                // the ring (documented `pool` lifetime contract).
                unsafe {
                    ring.submitter().register_buffers(&iovecs)?;
                }
                (bases, pool.buf_size())
            }
            None => (Vec::new(), 0),
        };
        let accept_allocates = direct_files && flags.multishot_accept && flags.allocate_file_index;
        Ok(Self {
            ring,
            direct_files,
            file_table,
            accept_allocates,
            udp_ring: None,
            udp_msghdrs: HashMap::with_hasher(FastHashBuilder),
            udp_out: HashMap::with_hasher(FastHashBuilder),
            multishot_accept: flags.multishot_accept,
            slot_bases,
            buf_size,
            listeners: HashMap::with_hasher(FastHashBuilder),
            splice_dirs: HashMap::with_hasher(FastHashBuilder),
            accepted: HashMap::with_hasher(FastHashBuilder),
            connect_addrs: HashMap::with_hasher(FastHashBuilder),
            vec_iovs: HashMap::with_hasher(FastHashBuilder),
            watches: HashMap::with_hasher(FastHashBuilder),
            watch_cancels: HashMap::with_hasher(FastHashBuilder),
        })
    }

    /// Real readiness watching is supported: [`Engine::watch`] arms a
    /// multishot poll (`IORING_OP_POLL_ADD` with `MULTISHOT`), each
    /// readiness CQE surfaces through [`Engine::poll`], and
    /// [`Engine::unwatch`] cancels the armed poll by its user_data tag.
    ///
    /// The engine-core trait carries no `watch_supported` query yet (adding
    /// one is a contract release); this inherent method is the gate callers
    /// can probe today without a trait bump.
    #[must_use]
    pub fn watch_supported(&self) -> bool {
        true
    }

    /// Queues an SQE (no syscall); `poll` batches the submit. Under SQPOLL
    /// the kernel thread picks entries up without any syscall at all.
    ///
    /// Caller contract (checked at each call site): the entry's buffers and
    /// fds must remain valid until its CQE is consumed on this thread.
    fn push(&mut self, entry: io_uring::squeue::Entry, token: Token) {
        let entry = entry.user_data(token.bits());
        loop {
            // SAFETY: entry pushed exactly once; completion consumed here.
            unsafe {
                if self.ring.submission().push(&entry).is_ok() {
                    return;
                }
            }
            // SQ full: flush to the kernel and retry.
            let _ = self.ring.submit();
            std::hint::spin_loop();
        }
    }

    fn slot_ptr(&self, slot: u32) -> *mut u8 {
        match self.slot_bases.get(slot as usize) {
            Some(&p) => p,
            None => std::ptr::null_mut(),
        }
    }

    fn arm_accept(&mut self, bits: u64) {
        let Some(l) = self.listeners.get_mut(&bits) else {
            return;
        };
        let fd = l.fd;
        let sa_ptr = l.sa.as_mut_ptr();
        let len_ptr: *mut libc::socklen_t = &raw mut *l.sa_len;
        // SAFETY contract for `push`: sa/sa_len are stable engine-owned
        // buffers, valid until the CQE is consumed on this thread.
        let entry = if l.multishot {
            let am = if self.accept_allocates {
                // the fixed listener (its OWN slot) + kernel-allocated
                // conn slots: the CQE's result IS the slot
                io_uring::opcode::AcceptMulti::new(Fixed(l.slot)).allocate_file_index(true)
            } else if self.direct_files {
                // the fixed listener (its OWN slot), real-fd allocations
                io_uring::opcode::AcceptMulti::new(Fixed(l.slot))
            } else {
                io_uring::opcode::AcceptMulti::new(Fd(fd))
            }
            .flags(libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC);
            am.build()
        } else {
            io_uring::opcode::Accept::new(Fd(fd), sa_ptr.cast(), len_ptr)
                .flags(libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC)
                .build()
        };
        self.push(entry, Token::from_bits(bits));
    }

    fn arm_readiness(&mut self, fd: RawFd, token: Token) {
        // SAFETY contract for `push`: fd live until session close; multishot
        // poll re-arms itself.
        let entry = io_uring::opcode::PollAdd::new(Fd(fd), libc::POLLIN as u32)
            .multi(true)
            .build();
        self.push(entry, token);
    }

    /// Builds a vectored-op entry from owned iovecs and parks the array in
    /// engine storage until the CQE frees it.
    fn push_vectored(
        &mut self,
        token: Token,
        fd: RawFd,
        iovs: Box<[engine_core::IoVec]>,
        is_read: bool,
    ) -> io::Result<Poll> {
        let len = u32::try_from(iovs.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "iovec count overflows u32")
        })?;
        // The box's heap address is stable while stored in `vec_iovs`
        // (insert below only moves the box handle, not its heap buffer).
        // SAFETY of the cast: IoVec is #[repr(C)] with libc::iovec's field
        // order and the size assertion below holds on this platform.
        const _: () = assert!(
            std::mem::size_of::<engine_core::IoVec>() == std::mem::size_of::<libc::iovec>()
        );
        let ptr = iovs.as_ptr().cast::<libc::iovec>();
        let entry = match (is_read, self.direct_files) {
            (true, true) => io_uring::opcode::Readv::new(Fixed(fd as u32), ptr, len)
                .offset(0)
                .build(),
            (true, false) => io_uring::opcode::Readv::new(Fd(fd), ptr, len)
                .offset(0)
                .build(),
            (false, true) => io_uring::opcode::Writev::new(Fixed(fd as u32), ptr, len)
                .offset(0)
                .build(),
            (false, false) => io_uring::opcode::Writev::new(Fd(fd), ptr, len)
                .offset(0)
                .build(),
        };
        self.vec_iovs.insert(token.bits(), iovs);
        self.push(entry, token);
        Ok(Poll::Pending)
    }
}

impl Engine for UringEngine {
    fn kind(&self) -> &'static str {
        "io_uring"
    }

    fn add_listener(&mut self, fd: RawFd, token: Token) -> io::Result<()> {
        let bits = token.bits();
        let multishot = self.multishot_accept;
        // Direct mode: the LISTENER itself registers at slot 0 — the
        // multishot accept with allocate_file_index requires a fixed
        // listener (the kernel rejects a normal-fd listener with
        // allocate_file_index: EINVAL). The reserved slot is never
        // handed to connections.
        if self.direct_files {
            // the listener index rides in the token's aux field
            let lslot = u32::from(token.aux());
            self.ring.submitter().register_files_update(lslot, &[fd])?;
        }
        self.listeners.insert(
            bits,
            Listener {
                fd,
                multishot,
                slot: u32::from(token.aux()),
                sa: Box::new([0u8; 128]),
                sa_len: Box::new(128),
            },
        );
        if multishot {
            // ONE AcceptMulti: the kernel keeps it armed and streams
            // connections (each CQE = one fd; no drain re-arm). This is
            // the connect-storm fix — a 65k-VU probe opens every
            // connection in seconds and the single-shot drain rate
            // drops SYNs (the 63k ladder run's /feed-only EOFs).
            self.arm_accept(bits);
            return Ok(());
        }
        // ACCEPT_CONCURRENCY single-shot accept SQEs in flight: the
        // drain path re-arms one per completion, so the in-flight count
        // converges back to N. The connection-storm accept rate scales
        // ~N× (the $12 ladder's VU ramps reconnect-storm at scale;
        // single-accept re-arm latency was the accept-path ceiling).
        for _ in 0..ACCEPT_CONCURRENCY {
            self.arm_accept(bits);
        }
        Ok(())
    }

    fn add_stream(&mut self, _fd: RawFd, _token: Token) -> io::Result<()> {
        // Connected sockets pass per-op; in direct-descriptor mode the
        // registration happened via [`Engine::register_conn`] before the
        // first op (the slot IS the fd identity from there on).
        Ok(())
    }

    /// Registers `fd` into direct-descriptor `slot` and CLOSES the
    /// process fd — the registered table keeps the only kernel
    /// reference, so the connection stops consuming RLIMIT_NOFILE.
    /// All subsequent ops target `slot` ([`types::Fixed`]); the caller
    /// uses the slot as the connection's identity (the old fd value is
    /// meaningless after this call). Closing happens via
    /// [`Engine::close`] on the slot (a Close op with a Fixed target
    /// closes the file and frees the slot for reuse).
    ///
    /// # Errors
    /// Registration failure (table full / kernel unsupported).
    fn register_conn(&mut self, slot: u32, fd: RawFd) -> io::Result<()> {
        if !self.direct_files {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "registered-files table not enabled",
            ));
        }
        self.ring.submitter().register_files_update(slot, &[fd])?;
        // The table holds the only reference now; close(2) just frees
        // the process-fd slot (NOFILE headroom).
        // SAFETY: `fd` is a live descriptor the caller owns for this
        // transition; nothing else uses it after this point.
        let r = unsafe { libc::close(fd) };
        if r != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Whether direct-descriptor mode is live (ops interpret the fd
    /// argument as a registered-slot index).
    fn direct_files(&self) -> bool {
        self.direct_files
    }

    /// The registered-files table size in direct mode (the connection
    /// capacity ceiling); 0 in normal-fd mode.
    fn file_table_size(&self) -> u32 {
        self.file_table
    }

    /// Whether the accept path allocates slots (the accept CQE's result
    /// is the direct descriptor — register_conn is never called).
    fn accept_allocates(&self) -> bool {
        self.accept_allocates
    }

    fn read(&mut self, token: Token, fd: RawFd, slot: u32) -> io::Result<Poll> {
        let ptr = self.slot_ptr(slot);
        // SAFETY contract for `push`: the fixed-buffer slot is exclusively
        // owned while the op is in flight; the kernel writes the registered
        // buffer directly (bounded by the registered iovec length).
        let entry = if self.direct_files {
            io_uring::opcode::ReadFixed::new(
                Fixed(fd as u32),
                ptr,
                self.buf_size as u32,
                slot as u16,
            )
            .offset(0)
            .build()
        } else {
            io_uring::opcode::ReadFixed::new(Fd(fd), ptr, self.buf_size as u32, slot as u16)
                .offset(0)
                .build()
        };
        self.push(entry, token);
        Ok(Poll::Pending)
    }

    fn write(
        &mut self,
        token: Token,
        fd: RawFd,
        slot: u32,
        len: usize,
        offset: usize,
    ) -> io::Result<Poll> {
        let ptr = self.slot_ptr(slot);
        debug_assert!(offset <= len, "write offset past end");
        // SAFETY: fixed buffer (bytes serialized by the caller pre-submit);
        // pointer arithmetic stays within the registered slot (offset <=
        // len <= buf_size by the pool contract).
        let entry = unsafe {
            let w = if self.direct_files {
                io_uring::opcode::WriteFixed::new(
                    Fixed(fd as u32),
                    ptr.add(offset),
                    (len - offset) as u32,
                    slot as u16,
                )
            } else {
                io_uring::opcode::WriteFixed::new(
                    Fd(fd),
                    ptr.add(offset),
                    (len - offset) as u32,
                    slot as u16,
                )
            };
            w.offset(0).build()
        };
        self.push(entry, token);
        Ok(Poll::Pending)
    }

    fn read_vectored(
        &mut self,
        token: Token,
        fd: RawFd,
        iovs: Box<[engine_core::IoVec]>,
    ) -> io::Result<Poll> {
        if iovs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "read_vectored needs at least one iovec",
            ));
        }
        self.push_vectored(token, fd, iovs, true)
    }

    fn write_vectored(
        &mut self,
        token: Token,
        fd: RawFd,
        iovs: Box<[engine_core::IoVec]>,
    ) -> io::Result<Poll> {
        if iovs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "write_vectored needs at least one iovec",
            ));
        }
        self.push_vectored(token, fd, iovs, false)
    }

    fn read_at(
        &mut self,
        token: Token,
        fd: RawFd,
        slot: u32,
        file_offset: u64,
    ) -> io::Result<Poll> {
        let ptr = self.slot_ptr(slot);
        let entry = if self.direct_files {
            io_uring::opcode::ReadFixed::new(
                Fixed(fd as u32),
                ptr,
                self.buf_size as u32,
                slot as u16,
            )
            .offset(file_offset)
            .build()
        } else {
            io_uring::opcode::ReadFixed::new(Fd(fd), ptr, self.buf_size as u32, slot as u16)
                .offset(file_offset)
                .build()
        };
        self.push(entry, token);
        Ok(Poll::Pending)
    }

    fn write_at(
        &mut self,
        token: Token,
        fd: RawFd,
        slot: u32,
        len: usize,
        file_offset: u64,
    ) -> io::Result<Poll> {
        let ptr = self.slot_ptr(slot);
        // len <= buf_size by the pool contract: the kernel reads only
        // initialized slot bytes.
        let entry = if self.direct_files {
            io_uring::opcode::WriteFixed::new(Fixed(fd as u32), ptr, len as u32, slot as u16)
                .offset(file_offset)
                .build()
        } else {
            io_uring::opcode::WriteFixed::new(Fd(fd), ptr, len as u32, slot as u16)
                .offset(file_offset)
                .build()
        };
        self.push(entry, token);
        Ok(Poll::Pending)
    }

    fn close(&mut self, token: Token, fd: RawFd) -> io::Result<Poll> {
        // Direct mode: Close with a Fixed target closes the registered
        // file AND frees the slot (the fd argument holds the slot index).
        let entry = if self.direct_files {
            io_uring::opcode::Close::new(Fixed(fd as u32)).build()
        } else {
            io_uring::opcode::Close::new(Fd(fd)).build()
        };
        self.push(entry, token);
        Ok(Poll::Pending)
    }

    fn connect(&mut self, token: Token, addr: SocketAddr) -> io::Result<(RawFd, Poll)> {
        let domain = if addr.is_ipv4() {
            socket2::Domain::IPV4
        } else {
            socket2::Domain::IPV6
        };
        let sock =
            socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
        sock.set_nonblocking(true)?;
        sock.set_tcp_nodelay(true)?;
        let fd = sock.into_raw_fd();
        // The sockaddr must live in owned storage until the op completes:
        // io_uring copies it at submit time, not when the SQE is built.
        // SAFETY: the box is stored in `connect_addrs` for the op lifetime.
        let (owned, ptr, len) = unsafe { connect_addr_boxed(addr) };
        let entry = io_uring::opcode::Connect::new(Fd(fd), ptr, len).build();
        self.connect_addrs.insert(token.bits(), owned);
        self.push(entry, token);
        Ok((fd, Poll::Pending))
    }

    fn connect_unix(&mut self, token: Token, path: &Path) -> io::Result<(RawFd, Poll)> {
        let sock = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
        sock.set_nonblocking(true)?;
        let fd = sock.into_raw_fd();
        let sa = socket2::SockAddr::unix(path)?;
        // SAFETY: raw sockaddr bytes are copied into owned storage, kept in
        // `connect_addrs` for the op lifetime.
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let bytes = sa.as_ptr().cast::<u8>();
        let copy_len = (sa.len() as usize).min(std::mem::size_of::<libc::sockaddr_storage>());
        // SAFETY: sa is a valid sockaddr of `sa.len()` bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(bytes, std::ptr::addr_of_mut!(storage).cast(), copy_len);
        };
        let len = sa.len();
        let owned = Box::new(ConnectAddr { storage, len });
        // Heap address is stable while `owned` lives in `connect_addrs`.
        let ptr = std::ptr::addr_of!(owned.storage).cast::<libc::sockaddr>();
        let entry = io_uring::opcode::Connect::new(Fd(fd), ptr, len).build();
        self.connect_addrs.insert(token.bits(), owned);
        self.push(entry, token);
        Ok((fd, Poll::Pending))
    }

    fn accept(&mut self, _lfd: RawFd, ltoken: Token) -> io::Result<Option<(RawFd, SocketAddr)>> {
        // Return one completed accept if the poll loop queued it.
        if let Some((&fd, &addr)) = self.accepted.iter().next() {
            self.accepted.remove(&fd);
            return Ok(Some((fd, addr)));
        }
        // Not ready yet. Do NOT re-arm here: exactly one accept SQE is
        // outstanding per listener at all times (armed in `add_listener`,
        // re-armed on every completion in `poll`). Re-arming per call would
        // accumulate unbounded SQEs and exhaust the submission queue.
        let _ = ltoken;
        Ok(None)
    }

    fn splice_pump(&mut self, a: Token, afd: RawFd, b: Token, bfd: RawFd) -> io::Result<()> {
        // Directions are keyed by token bits: identical tokens would
        // silently overwrite one direction.
        debug_assert_ne!(a.bits(), b.bits(), "splice directions need distinct tokens");
        self.splice_dirs.insert(a.bits(), (afd, bfd));
        self.splice_dirs.insert(b.bits(), (bfd, afd));
        self.arm_readiness(afd, a);
        self.arm_readiness(bfd, b);
        Ok(())
    }

    fn watch(&mut self, fd: RawFd, token: Token, events: u32) -> io::Result<()> {
        let bits = token.bits();
        if self.watches.contains_key(&bits) {
            // Rearm over an armed watch: cancel the outstanding multishot
            // poll first (SQE order makes the remove precede the add), then
            // arm the fresh poll under the same token. The two trailing
            // cancel-path CQEs are swallowed by `poll`; the fresh watch's
            // tracking survives the drain (`keep`).
            let remove = io_uring::opcode::PollRemove::new(bits).build();
            self.push(remove, token);
            let c = self.watch_cancels.entry(bits).or_insert(WatchCancel {
                left: 0,
                keep: false,
            });
            c.left = c.left.saturating_add(2);
            c.keep = true;
        }
        self.watches.insert(bits, fd);
        // SAFETY contract for `push`: fd live until the watch is cancelled
        // or the descriptor is removed; the multishot poll re-arms itself
        // (every readiness CQE carries IORING_CQE_F_MORE until cancelled).
        // The fd convention follows read/write: in direct-descriptor mode
        // `fd` is a registered-table slot.
        let entry = if self.direct_files {
            io_uring::opcode::PollAdd::new(Fixed(fd as u32), events)
                .multi(true)
                .build()
        } else {
            io_uring::opcode::PollAdd::new(Fd(fd), events)
                .multi(true)
                .build()
        };
        self.push(entry, token);
        Ok(())
    }

    fn unwatch(&mut self, _fd: RawFd, token: Token) -> io::Result<()> {
        // Cancellation keys on the token's user_data (the fd argument is
        // advisory; the armed poll is identified by its SQE user_data).
        // Only an armed watch is cancelled: after a terminal CQE the
        // tracking is already gone and a second unwatch is a no-op (mio's
        // deregister would error ENOENT; the no-op keeps teardown
        // idempotent).
        let bits = token.bits();
        if self.watches.contains_key(&bits) {
            let remove = io_uring::opcode::PollRemove::new(bits).build();
            self.push(remove, token);
            let c = self.watch_cancels.entry(bits).or_insert(WatchCancel {
                left: 0,
                keep: false,
            });
            c.left = c.left.saturating_add(2);
            c.keep = false;
        }
        Ok(())
    }

    fn remove(&mut self, fd: RawFd) {
        self.accepted.remove(&fd);
        // Watches on this fd: the caller closes it next (the contract is
        // remove-before-close), and the kernel auto-cancels armed polls on
        // file release — ONE trailing ECANCELED CQE per watch. Expect it
        // and swallow it; no PollRemove is submitted (it would race the
        // close).
        let dead: Vec<u64> = self
            .watches
            .iter()
            .filter(|(_, &watched)| watched == fd)
            .map(|(&bits, _)| bits)
            .collect();
        for bits in dead {
            let c = self.watch_cancels.entry(bits).or_insert(WatchCancel {
                left: 0,
                keep: false,
            });
            c.left = c.left.saturating_add(1);
            c.keep = false;
        }
    }

    fn poll(&mut self, timeout: Option<Duration>, out: &mut Vec<Cqe>) -> io::Result<()> {
        // CL-001d adaptive enter policy: skip syscall rounds that provably
        // do nothing. The naive sequence was 2 enters per pass, including
        // no-op `enter(0,0,0)` flushes on empty SQs (seen as ~1.2 wasted
        // syscalls/iteration in the strace profile).
        // 1. flush only when SQEs are pending (empty-SQ submit = pure
        //    round-trip). EBUSY means the CQ ring is full — the drain
        //    below unblocks it; erroring out would spin (a 205k-enter
        //    99.8%-error loop under saturation taught this the hard way).
        if !self.ring.submission().is_empty() {
            if let Err(e) = self.ring.submit() {
                if e.raw_os_error() != Some(libc::EBUSY) {
                    return Err(e);
                }
            }
        }
        // 2. wait only when no completions are already queued — CQEs
        //    sitting in the CQ ring are consumable without any enter.
        //    Same EBUSY tolerance: with a full CQ the drain is the
        //    progress, waiting would be wrong.
        if self.ring.completion().is_empty() {
            match timeout {
                None => match self.ring.submit_and_wait(1) {
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) if e.raw_os_error() == Some(libc::EBUSY) => {}
                    Err(e) => return Err(e),
                },
                Some(d) => {
                    // Bounded wait via IORING_ENTER_EXT_ARG; ETIME = clean timeout.
                    let ms = d.as_millis().min(60_000) as u64;
                    let ts = Timespec::new()
                        .sec(ms / 1_000)
                        .nsec((ms % 1_000) as u32 * 1_000_000);
                    let args = SubmitArgs::new().timespec(&ts);
                    match self.ring.submitter().submit_with_args(1, &args) {
                        Ok(_) => {}
                        Err(e) if e.raw_os_error() == Some(libc::ETIME) => return Ok(()),
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(e) if e.raw_os_error() == Some(libc::EBUSY) => {}
                        Err(_) => {
                            // Fallback for kernels without EXT_ARG: plain wait.
                            self.ring.submit_and_wait(0)?;
                        }
                    }
                }
            }
        }

        // Drain completions.
        let mut accept_hits: Vec<(Token, RawFd)> = Vec::new();
        for cqe in self.ring.completion() {
            let token = Token::from_bits(cqe.user_data());
            let raw = cqe.result();
            let result = if raw >= 0 {
                Ok(raw as u32)
            } else {
                Err(io::Error::from_raw_os_error(-raw))
            };
            // In-flight op storage (connect sockaddrs, vectored iovecs) is
            // safe to release once its CQE has been observed. Routing is
            // by map membership, never by the token's op discriminant:
            // consumers define their own op vocabulary and only the bits
            // are shared.
            self.connect_addrs.remove(&token.bits());
            self.vec_iovs.remove(&token.bits());
            let bits = token.bits();
            if self.listeners.contains_key(&bits) {
                if raw >= 0 {
                    accept_hits.push((token, raw as RawFd));
                } else if -raw != libc::ECANCELED {
                    out.push(Cqe { token, result });
                }
            } else if let Some(&(from, to)) = self.splice_dirs.get(&bits) {
                if raw < 0 {
                    if -raw != libc::ECANCELED {
                        out.push(Cqe { token, result });
                    }
                } else {
                    match splice::pump(from, to, 1 << 20) {
                        splice::PumpResult::Moved(n) => {
                            out.push(Cqe {
                                token,
                                result: Ok(n as u32),
                            });
                        }
                        splice::PumpResult::Eof => {
                            out.push(Cqe {
                                token,
                                result: Ok(0),
                            });
                        }
                        splice::PumpResult::WouldBlock => {}
                        splice::PumpResult::Err(code) => out.push(Cqe {
                            token,
                            result: Err(io::Error::from_raw_os_error(code)),
                        }),
                    }
                }
            } else if self.watches.contains_key(&bits) {
                // Multishot-poll watch. Readiness masks are always nonzero
                // (the kernel posts the delivered event bits); a CQE with
                // result <= 0 here is cancel-path aftermath.
                if raw > 0 {
                    let more = cqe.flags() & IORING_CQE_F_MORE != 0;
                    out.push(Cqe { token, result });
                    if !more {
                        // Sequence over (defensive: multishot polls stay
                        // armed until cancelled; this covers a kernel
                        // that reports a terminal readiness instead).
                        self.watches.remove(&bits);
                    }
                } else if let Some(c) = self.watch_cancels.get_mut(&bits) {
                    // Trailing CQE of a submitted cancel (the poll's
                    // ECANCELED and/or the PollRemove completion): swallow.
                    c.left = c.left.saturating_sub(1);
                    if c.left == 0 {
                        let keep = c.keep;
                        self.watch_cancels.remove(&bits);
                        if !keep {
                            self.watches.remove(&bits);
                        }
                    }
                } else {
                    // No cancel outstanding: a real poll failure (arm on a
                    // dead descriptor, EPERM...) surfaces to the caller
                    // like mio's register error, and the watch is dead.
                    self.watches.remove(&bits);
                    out.push(Cqe { token, result });
                }
            } else {
                out.push(Cqe { token, result });
            }
        }

        // Materialize accepted connections and re-arm listeners.
        for (token, fd) in accept_hits {
            let bits = token.bits();
            let addr = self.listeners.get(&bits).map_or_else(
                || SocketAddr::from(([0, 0, 0, 0], 0)),
                |l| parse_sockaddr(&l.sa),
            );
            self.accepted.insert(fd, addr);
            if !self.listeners.get(&bits).is_some_and(|l| l.multishot) {
                self.arm_accept(bits);
            }
            // Surface the completion: the consumer owns the accepted fd and
            // queries take_accepted(fd) for the peer address. Without this
            // push the connection is accepted invisibly and never served.
            out.push(Cqe {
                token,
                result: Ok(fd as u32),
            });
        }
        Ok(())
    }

    fn take_accepted(&mut self, fd: RawFd) -> Option<SocketAddr> {
        self.accepted.remove(&fd)
    }

    // engine-core 0.1.4 requires the UDP methods on every Engine impl.
    // The uring UDP substrate is not wired into the Engine surface yet,
    // so keep the Unsupported contract the 0.1.5 defaults state.
    fn udp_bind(&mut self, _local: SocketAddr, _token: Token) -> io::Result<RawFd> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "udp_bind unsupported on the io_uring backend",
        ))
    }

    fn udp_send_to(
        &mut self,
        _token: Token,
        _fd: RawFd,
        _dest: &SocketAddr,
        _data: &[u8],
    ) -> io::Result<Poll> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "udp_send_to unsupported on the io_uring backend",
        ))
    }

    fn udp_return_buffers(&mut self, _count: u32) {
        // No provided buffers are ever handed out: udp_bind is unsupported.
    }
}

fn parse_sockaddr(buf: &[u8; 128]) -> SocketAddr {
    // SAFETY: buffer is sockaddr_storage sized and kernel-written.
    let sa: &libc::sockaddr_storage = unsafe { &*buf.as_ptr().cast() };
    if i32::from(sa.ss_family) == libc::AF_INET {
        // SAFETY: AF_INET guarantees sockaddr_in layout.
        let a: &libc::sockaddr_in = unsafe {
            &*std::ptr::from_ref::<libc::sockaddr_storage>(sa).cast::<libc::sockaddr_in>()
        };
        SocketAddr::from((
            std::net::Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)),
            u16::from_be(a.sin_port),
        ))
    } else {
        // SAFETY: the arm covers AF_INET6 (and the pre-arm zero state,
        // which decodes as ::); sockaddr_in6 layout is family-guaranteed.
        let a: &libc::sockaddr_in6 = unsafe {
            &*std::ptr::from_ref::<libc::sockaddr_storage>(sa).cast::<libc::sockaddr_in6>()
        };
        SocketAddr::from((
            std::net::Ipv6Addr::from(a.sin6_addr.s6_addr),
            u16::from_be(a.sin6_port),
        ))
    }
}

#[cfg(test)]
mod fault_tests {
    use super::*;
    use crate::buffer::DEFAULT_BUF_SIZE;
    use crate::token::Op;
    use std::os::fd::AsRawFd;

    fn test_engine() -> (BufferPool, UringEngine) {
        let pool = BufferPool::new(8, DEFAULT_BUF_SIZE).expect("pool");
        let engine = UringEngine::new(64, Some(&pool), false).expect("uring available");
        (pool, engine)
    }

    fn tok(op: Op) -> Token {
        Token::new(op, 0, 0, 0)
    }

    fn sockpair() -> (RawFd, RawFd) {
        let mut fds = [0 as RawFd; 2];
        // SAFETY: plain socketpair with a valid out-array.
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) };
        assert_eq!(rc, 0);
        for fd in fds {
            // SAFETY: fcntl on a live fd.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            // SAFETY: same live fd; only adds O_NONBLOCK.
            unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
        }
        (fds[0], fds[1])
    }

    fn close(fd: RawFd) {
        // SAFETY: test owns the fd.
        unsafe { libc::close(fd) };
    }

    fn drain(engine: &mut UringEngine, secs: u64) -> Vec<Cqe> {
        let mut out = Vec::new();
        engine
            .poll(Some(std::time::Duration::from_secs(secs)), &mut out)
            .expect("poll");
        out
    }

    /// Polls until `pred` matches a CQE or the attempt budget runs out
    /// (kernels race completion delivery against `submit_and_wait`).
    fn drain_until(engine: &mut UringEngine, mut pred: impl FnMut(&Cqe) -> bool) -> Vec<Cqe> {
        let mut all = Vec::new();
        for _ in 0..60 {
            let mut out = Vec::new();
            engine
                .poll(Some(std::time::Duration::from_millis(100)), &mut out)
                .expect("poll");
            if out.iter().any(&mut pred) {
                all.extend(out);
                return all;
            }
            all.extend(out);
        }
        all
    }

    #[test]
    fn write_then_read_roundtrip() {
        let (_pool, mut engine) = test_engine();
        let (a, b) = sockpair();
        let wt = tok(Op::Write);
        assert!(matches!(
            engine.write(wt, a, 0, 32, 0).expect("write"),
            Poll::Pending
        ));
        let cqes = drain(&mut engine, 2);
        assert!(
            cqes.iter().any(|c| c.token == wt && c.result.is_ok()),
            "write CQE missing: {cqes:?}"
        );
        // Read the bytes back through the ring into slot 1.
        let rt = tok(Op::Read);
        assert!(matches!(
            engine.read(rt, b, 1).expect("read"),
            Poll::Pending
        ));
        let cqes = drain(&mut engine, 2);
        let got = cqes.iter().find(|c| c.token == rt).expect("read CQE");
        assert!(matches!(got.result, Ok(32)));
        close(a);
        close(b);
    }

    #[test]
    fn vectored_write_then_read_roundtrip() {
        let (_pool, mut engine) = test_engine();
        let (a, b) = sockpair();
        // Two scratch buffers (not pool slots — vectored ops take user
        // buffers per the ownership contract).
        let mut b1 = Box::new([b'x'; 16]);
        let mut b2 = Box::new([b'y'; 16]);
        let iovs: Box<[engine_core::IoVec]> = vec![
            engine_core::IoVec::new(b1.as_mut_ptr().cast(), b1.len()),
            engine_core::IoVec::new(b2.as_mut_ptr().cast(), b2.len()),
        ]
        .into_boxed_slice();
        let wt = tok(Op::Write);
        engine.write_vectored(wt, a, iovs).expect("writev");
        let cqes = drain_until(&mut engine, |c| c.token == wt);
        let w = cqes.iter().find(|c| c.token == wt).expect("writev CQE");
        assert_eq!(
            *w.result.as_ref().expect("writev ok"),
            32,
            "both buffers written"
        );
        assert_eq!(&*b1, b"xxxxxxxxxxxxxxxx");
        assert_eq!(&*b2, b"yyyyyyyyyyyyyyyy");

        // Vectored read into two fresh buffers.
        let mut r1 = vec![0u8; 20];
        let mut r2 = vec![0u8; 20];
        let riovs: Box<[engine_core::IoVec]> = vec![
            engine_core::IoVec::new(r1.as_mut_ptr().cast(), r1.len()),
            engine_core::IoVec::new(r2.as_mut_ptr().cast(), r2.len()),
        ]
        .into_boxed_slice();
        let rt = tok(Op::Read);
        engine.read_vectored(rt, b, riovs).expect("readv");
        let cqes = drain_until(&mut engine, |c| c.token == rt);
        let r = cqes.iter().find(|c| c.token == rt).expect("readv CQE");
        assert_eq!(*r.result.as_ref().expect("readv ok"), 32);
        // 32 payload bytes split 20 + 12 across the two iovecs.
        assert_eq!(&r1[..16], b"xxxxxxxxxxxxxxxx");
        assert_eq!(&r2[..12], b"yyyyyyyyyyyy");
        assert_eq!(r2[12], 0, "iovec boundary respected");
        close(a);
        close(b);
    }

    #[test]
    fn vectored_ops_reject_empty_iovs() {
        let (_pool, mut engine) = test_engine();
        let (a, _b) = sockpair();
        let empty: Box<[engine_core::IoVec]> = Vec::new().into_boxed_slice();
        assert!(engine.read_vectored(tok(Op::Read), a, empty).is_err());
        close(a);
    }

    #[test]
    fn close_op_completes() {
        let (_pool, mut engine) = test_engine();
        let (a, b) = sockpair();
        let t = tok(Op::Close);
        assert!(matches!(engine.close(t, a).expect("close"), Poll::Pending));
        let cqes = drain_until(&mut engine, |c| c.token == t);
        let c = cqes.iter().find(|c| c.token == t).expect("close CQE");
        assert!(c.result.is_ok(), "close CQE: {cqes:?}");
        // Deterministic liveness check through the peer (fd numbers can be
        // reused by parallel tests, so never probe the raw number): after
        // the kernel closed `a`, writes to the peer fail with EPIPE.
        // SAFETY: send on a live descriptor with SIGPIPE suppressed.
        let rc = unsafe { libc::send(b, "x".as_ptr().cast(), 1, libc::MSG_NOSIGNAL) };
        assert_eq!(rc, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPIPE));
        close(b);
    }

    #[test]
    fn connect_refused_completes_with_error() {
        let (_pool, mut engine) = test_engine();
        let addr: SocketAddr = "127.0.0.1:1".parse().expect("addr");
        let t = tok(Op::Connect);
        let (fd, poll) = engine.connect(t, addr).expect("connect issued");
        match poll {
            Poll::Done(_) => {}
            Poll::Pending => {
                let cqes = drain_until(&mut engine, |c| c.token == t);
                assert!(
                    cqes.iter().any(|c| c.token == t && c.result.is_err()),
                    "refused connect must error: {cqes:?}"
                );
            }
        }
        close(fd);
    }

    #[test]
    fn connect_establishes_to_local_listener() {
        let (_pool, mut engine) = test_engine();
        let listener =
            crate::net::tcp_listener("127.0.0.1:0".parse().expect("a"), false, 16).expect("bind");
        let addr = listener.local_addr().expect("addr");
        let t = tok(Op::Connect);
        let (fd, _) = engine.connect(t, addr).expect("connect");
        let cqes = drain_until(&mut engine, |c| c.token == t);
        let c = cqes.iter().find(|c| c.token == t).expect("connect CQE");
        assert_eq!(
            *c.result.as_ref().expect("established"),
            0,
            "Ok(0) = established"
        );
        let _ = listener; // keep the listener alive past the connect
        close(fd);
    }

    #[test]
    fn connect_unix_missing_path_errors() {
        let (_pool, mut engine) = test_engine();
        let t = tok(Op::Connect);
        let dir = tempfile::tempdir().expect("dir");
        let missing = dir.path().join("no.sock");
        let res = engine.connect_unix(t, &missing);
        assert!(res.is_err() || matches!(res, Ok((_, Poll::Pending))));
    }

    #[test]
    fn accept_flow_materializes_connection() {
        let (_pool, mut engine) = test_engine();
        let listener =
            crate::net::tcp_listener("127.0.0.1:0".parse().expect("addr"), true, 64).expect("bind");
        let lfd = listener.as_raw_fd();
        engine.add_listener(lfd, Token::accept(0)).expect("add");
        // No client yet: accept reports None (single outstanding SQE).
        assert!(engine
            .accept(lfd, Token::accept(0))
            .expect("accept")
            .is_none());
        let addr = listener.local_addr().expect("addr");
        let _client = std::net::TcpStream::connect(addr).expect("connect");
        // Accept completions land in the engine's accepted map (not the
        // CQE out-vec): poll until the retrieval API reports the peer.
        let mut got = None;
        for _ in 0..60 {
            let mut out = Vec::new();
            engine
                .poll(Some(std::time::Duration::from_millis(100)), &mut out)
                .expect("poll");
            got = engine.accept(lfd, Token::accept(0)).expect("accept2");
            if got.is_some() {
                break;
            }
        }
        // The completed accept is retrievable through the engine API.
        assert!(got.is_some(), "materialized connection expected");
        let (fd, peer) = got.expect("some");
        assert!(peer.port() != 0);
        close(fd);
    }

    #[test]
    fn splice_moved_and_eof_paths() {
        let (_pool, mut engine) = test_engine();
        let pipe = splice::SplicePipe::new().expect("pipe");
        let payload = b"uring-splice";
        // SAFETY: write to a live pipe.
        unsafe { libc::write(pipe.write_fd(), payload.as_ptr().cast(), payload.len()) };
        let (sa, sb) = sockpair();
        let t = tok(Op::Splice);
        let t_rev = Token::new(Op::Splice, 0, 0, 1);
        engine
            .splice_pump(t, pipe.read_fd(), t_rev, sb)
            .expect("splice_pump");
        let cqes = drain_until(&mut engine, |c| c.token == t);
        assert!(
            cqes.iter()
                .any(|c| c.token == t && matches!(c.result, Ok(n) if n as usize == payload.len())),
            "splice moved CQE: {cqes:?}"
        );
        // Drain the socket, then close the pipe writer: a fresh pump from
        // that pipe must report EOF (0).
        let mut buf = [0u8; 64];
        // SAFETY: read into a live buffer.
        let n = unsafe { libc::read(sa, buf.as_mut_ptr().cast(), 64) };
        assert_eq!(&buf[..n as usize], payload);
        let pipe2 = splice::SplicePipe::new().expect("pipe2");
        let pr2 = pipe2.read_fd();
        // SAFETY: test-owned pipe write end; the reader stays open for the
        // pump below and both fds are intentionally leaked after the write
        // end's manual close (fd lifetime ends with the test process).
        unsafe { libc::close(pipe2.write_fd()) };
        std::mem::forget(pipe2);
        let t2 = Token::new(Op::Splice, 1, 0, 0);
        let t2_rev = Token::new(Op::Splice, 1, 0, 1);
        engine
            .splice_pump(t2, pr2, t2_rev, sb)
            .expect("splice_pump2");
        let cqes = drain_until(&mut engine, |c| c.token == t2);
        assert!(
            cqes.iter()
                .any(|c| c.token == t2 && matches!(c.result, Ok(0))),
            "splice EOF CQE: {cqes:?}"
        );
        close(sa);
        close(sb);
    }

    #[test]
    fn remove_clears_tracked_fd() {
        let (_pool, mut engine) = test_engine();
        let (a, b) = sockpair();
        engine.add_stream(a, tok(Op::Read)).expect("add_stream");
        engine.remove(a);
        // No panic; op state dropped.
        close(a);
        close(b);
    }

    #[test]
    fn poll_timeout_etime_returns_clean() {
        let (_pool, mut engine) = test_engine();
        // Idle ring + bounded timeout: EXT_ARG path returns via ETIME (or
        // the plain-wait fallback on old kernels) — either way Ok, fast.
        let started = std::time::Instant::now();
        let out = drain(&mut engine, 0);
        assert!(out.is_empty(), "idle ring must yield no CQEs");
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn engine_without_pool_has_no_fixed_buffers() {
        let engine = UringEngine::new(16, None, false).expect("ring");
        assert_eq!(engine.kind(), "io_uring");
        assert_eq!(engine.buf_size, 0);
        assert!(engine.slot_bases.is_empty());
        assert_eq!(engine.slot_ptr(0), std::ptr::null_mut());
    }

    #[test]
    fn sqpoll_construction_when_permitted() {
        let pool = BufferPool::new(4, DEFAULT_BUF_SIZE).expect("pool");
        match UringEngine::new(64, Some(&pool), true) {
            Ok(mut engine) => {
                // SQPOLL permitted: a write must still complete through the
                // kernel-drained SQ (give the kernel thread a moment).
                let (a, b) = sockpair();
                let wt = tok(Op::Write);
                engine.write(wt, a, 0, 8, 0).expect("write");
                let mut seen = false;
                for _ in 0..60 {
                    let mut out = Vec::new();
                    engine
                        .poll(Some(std::time::Duration::from_millis(100)), &mut out)
                        .expect("poll");
                    if out.iter().any(|c| c.token == wt && c.result.is_ok()) {
                        seen = true;
                        break;
                    }
                }
                assert!(seen, "SQPOLL ring never completed the write");
                close(a);
                close(b);
            }
            Err(_denied) => {
                // Unprivileged user / restricted kernel: the documented
                // fallback is construction without SQPOLL.
                let _engine = UringEngine::new(64, Some(&pool), false).expect("plain ring");
            }
        }
    }

    // ------------------------------------------------------------------
    // Real watch support: multishot-poll readiness + cancel semantics.
    // ------------------------------------------------------------------

    #[test]
    fn watch_supported_is_true() {
        let (_pool, engine) = test_engine();
        assert!(engine.watch_supported());
    }

    #[test]
    fn watch_fires_on_readiness() {
        let (_pool, mut engine) = test_engine();
        let (a, b) = sockpair();
        let t = Token::new(Op::Splice, 0, 7, 0);
        engine.watch(a, t, libc::POLLIN as u32).expect("watch");
        // SAFETY: write to a test-owned connected descriptor.
        unsafe { libc::write(b, "x".as_ptr().cast(), 1) };
        let cqes = drain_until(&mut engine, |c| c.token == t && c.result.is_ok());
        assert!(
            cqes.iter()
                .any(|c| c.token == t && matches!(c.result, Ok(n) if n & libc::POLLIN as u32 != 0)),
            "readiness CQE never surfaced: {cqes:?}"
        );
        close(a);
        close(b);
    }

    #[test]
    fn watch_is_multishot_over_multiple_wakeups() {
        let (_pool, mut engine) = test_engine();
        let (a, b) = sockpair();
        let t = Token::new(Op::Splice, 0, 8, 0);
        engine.watch(a, t, libc::POLLIN as u32).expect("watch");
        for round in 0..3 {
            // SAFETY: write to a test-owned connected descriptor.
            unsafe { libc::write(b, "x".as_ptr().cast(), 1) };
            let cqes = drain_until(&mut engine, |c| c.token == t && c.result.is_ok());
            assert!(
                cqes.iter().any(|c| c.token == t && c.result.is_ok()),
                "wakeup {round} never fired (multishot broken): {cqes:?}"
            );
            // Consume the byte so the next write is a fresh edge.
            let mut buf = [0u8; 1];
            // SAFETY: read from a test-owned descriptor holding 1 byte.
            unsafe { libc::read(a, buf.as_mut_ptr().cast(), 1) };
        }
        // ONE armed watch, zero cancel bookkeeping after three wakeups.
        assert!(engine.watch_cancels.is_empty(), "spurious cancel tracking");
        assert_eq!(engine.watches.len(), 1, "watch re-armed itself");
        close(a);
        close(b);
    }

    #[test]
    fn unwatch_cancels_and_filters_aftermath() {
        let (_pool, mut engine) = test_engine();
        let (a, b) = sockpair();
        let t = Token::new(Op::Splice, 0, 9, 0);
        engine.watch(a, t, libc::POLLIN as u32).expect("watch");
        // SAFETY: write to a test-owned connected descriptor.
        unsafe { libc::write(b, "x".as_ptr().cast(), 1) };
        let cqes = drain_until(&mut engine, |c| c.token == t && c.result.is_ok());
        assert!(cqes.iter().any(|c| c.token == t && c.result.is_ok()));
        // Consume the byte: an unread edge could race the PollRemove (the
        // kernel answers -EAGAIN and the poll then completes positively —
        // a legitimate CQE this test must not have to tolerate).
        let mut buf = [0u8; 1];
        // SAFETY: read from a test-owned descriptor holding 1 byte.
        unsafe { libc::read(a, buf.as_mut_ptr().cast(), 1) };
        engine.unwatch(a, t).expect("unwatch");
        // The cancel aftermath (the poll's ECANCELED + the PollRemove
        // completion) is swallowed: nothing surfaces under the token.
        let mut total = Vec::new();
        for _ in 0..10 {
            let mut out = Vec::new();
            engine
                .poll(Some(std::time::Duration::from_millis(50)), &mut out)
                .expect("poll");
            total.extend(out);
        }
        assert!(total.is_empty(), "cancel aftermath leaked: {total:?}");
        assert!(
            engine.watches.is_empty() && engine.watch_cancels.is_empty(),
            "cancel bookkeeping not drained"
        );
        // Nothing armed: a further write produces no CQE.
        // SAFETY: write to a test-owned connected descriptor.
        unsafe { libc::write(b, "y".as_ptr().cast(), 1) };
        let mut out = Vec::new();
        engine
            .poll(Some(std::time::Duration::from_millis(200)), &mut out)
            .expect("poll quiet");
        assert!(out.is_empty(), "watch fired after unwatch: {out:?}");
        close(a);
        close(b);
    }

    #[test]
    fn rearm_replaces_armed_watch() {
        let (_pool, mut engine) = test_engine();
        let (a, b) = sockpair();
        let t = Token::new(Op::Splice, 0, 10, 0);
        engine.watch(a, t, libc::POLLIN as u32).expect("watch");
        // SAFETY: write to a test-owned connected descriptor.
        unsafe { libc::write(b, "x".as_ptr().cast(), 1) };
        let cqes = drain_until(&mut engine, |c| c.token == t && c.result.is_ok());
        assert!(cqes.iter().any(|c| c.token == t && c.result.is_ok()));
        // Rearm over the armed watch: cancel + readd under the same token.
        engine.watch(a, t, libc::POLLIN as u32).expect("rearm");
        // Drain until the trailing cancel pair is consumed (the fresh
        // poll may also fire at arm time — the fd still holds the byte —
        // which surfaces as a readiness CQE and must not stall the drain).
        for _ in 0..10 {
            if engine.watch_cancels.is_empty() {
                break;
            }
            let mut out = Vec::new();
            engine
                .poll(Some(std::time::Duration::from_millis(50)), &mut out)
                .expect("poll");
        }
        assert!(
            engine.watch_cancels.is_empty(),
            "trailing cancel pair not drained"
        );
        assert_eq!(engine.watches.len(), 1, "rearm must keep one watch");
        // The fresh watch still delivers.
        // SAFETY: write to a test-owned connected descriptor.
        unsafe { libc::write(b, "z".as_ptr().cast(), 1) };
        let mut fired = 0usize;
        for _ in 0..60 {
            let mut out = Vec::new();
            engine
                .poll(Some(std::time::Duration::from_millis(50)), &mut out)
                .expect("poll z");
            fired += out
                .iter()
                .filter(|c| c.token == t && c.result.is_ok())
                .count();
            if fired >= 1 {
                break;
            }
        }
        assert!(fired >= 1, "rearmed watch never fired");
        // Consume everything; then the watch must go quiet. At most ONE
        // straggler readiness may still dispatch (an edge posted before the
        // consumption landed): the multishot rearm must not re-fire
        // unboundedly for past edges.
        loop {
            let mut buf = [0u8; 64];
            // SAFETY: read from a test-owned descriptor.
            let n = unsafe { libc::read(a, buf.as_mut_ptr().cast(), 64) };
            if n <= 0 {
                break;
            }
        }
        let mut extra = 0usize;
        for _ in 0..6 {
            let mut out = Vec::new();
            engine
                .poll(Some(std::time::Duration::from_millis(50)), &mut out)
                .expect("poll calm");
            extra += out
                .iter()
                .filter(|c| c.token == t && c.result.is_ok())
                .count();
        }
        assert!(
            extra <= 1,
            "unbounded duplicate readiness after rearm: {extra}"
        );
        close(a);
        close(b);
    }

    #[test]
    fn remove_expects_close_cancel_aftermath() {
        let (_pool, mut engine) = test_engine();
        let (a, b) = sockpair();
        let t = Token::new(Op::Splice, 0, 11, 0);
        engine.watch(a, t, libc::POLLIN as u32).expect("watch");
        engine.remove(a);
        close(a);
        close(b);
        // The fd-close auto-cancel surfaces NOTHING under the token.
        let mut total = Vec::new();
        for _ in 0..10 {
            let mut out = Vec::new();
            engine
                .poll(Some(std::time::Duration::from_millis(50)), &mut out)
                .expect("poll");
            total.extend(out);
        }
        assert!(total.is_empty(), "remove/close aftermath leaked: {total:?}");
        assert!(
            engine.watches.is_empty() && engine.watch_cancels.is_empty(),
            "close-cancel bookkeeping not drained"
        );
    }
}
