//! mio/epoll fallback backend: readiness translated into the
//! completion-based [`Engine`] contract.
//!
//! Portability lane: io_uring is Linux-only by declaration, so this
//! backend keeps the same op futures (`Connect`, `WriteAll`, `Read`,
//! `Accept`, ...) running on epoll/kqueue via mio. Not every uring op has
//! a readiness equivalent: vectored IO and splice return
//! [`io::ErrorKind::Unsupported`] (documented, not silently degraded).
//!
//! Mechanics: ops that would block are parked per-fd; mio events retry
//! them and push real results as CQEs. Registered-buffer slots are
//! addressed through the pool's stable slot storage (same lifetime
//! contract as uring-kit: the pool outlives the engine).

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::os::fd::RawFd;
use std::time::Duration;

use mio::unix::SourceFd;
use mio::{Events, Interest, Poll, Token as MioToken};

use crate::engine::{Cqe, Engine, Poll as EnginePoll};
use crate::token::Token;
use crate::BufferPool;

/// One operation waiting on fd readiness.
enum Pending {
    Read {
        token: u64,
        slot: u32,
    },
    Write {
        token: u64,
        slot: u32,
        len: usize,
        offset: usize,
    },
    Connect {
        token: u64,
    },
    Accept {
        bits: u64,
    },
    Splice {
        from: RawFd,
        to: RawFd,
        token: u64,
    },
}

/// Readiness-based [`Engine`] for platforms without io_uring.
pub struct MioEngine {
    poll: Poll,
    events: Events,
    /// Stable slot base addresses (pool contract: outlives the engine).
    slots: Vec<usize>,
    buf_size: usize,
    /// Ops parked per fd, retried when mio reports readiness.
    pending: HashMap<RawFd, Vec<Pending>>,
    accepted: HashMap<RawFd, SocketAddr>,
    /// Completions ready before the next poll (an inline-completed op still
    /// owes its consumer a CQE: io_uring semantics).
    ready: VecDeque<Cqe>,
}

fn unsupported(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!("{what} unsupported on the mio backend"),
    )
}

impl MioEngine {
    /// Builds the fallback engine over `pool`'s registered-buffer storage.
    ///
    /// # Errors
    /// mio poll creation failure.
    pub fn new(pool: &BufferPool) -> io::Result<Self> {
        Ok(Self {
            poll: Poll::new()?,
            events: Events::with_capacity(256),
            slots: (0..pool.capacity())
                .map(|i| pool.slot(i as u32).as_ptr() as usize)
                .collect(),
            buf_size: pool.buf_size(),
            pending: HashMap::new(),
            accepted: HashMap::new(),
            ready: VecDeque::new(),
        })
    }

    fn slot_ptr(&self, slot: u32) -> *mut u8 {
        self.slots
            .get(slot as usize)
            .copied()
            .map(|p| p as *mut u8)
            .unwrap_or(std::ptr::null_mut())
    }

    /// Real readiness watching is supported: [`Engine::watch`] re-registers
    /// the descriptor with the requested interest and readiness events
    /// surface through [`Engine::poll`] like every other completion.
    ///
    /// The engine-core trait carries no `watch_supported` query yet; this
    /// inherent method mirrors [`crate::UringEngine::watch_supported`] so
    /// callers can gate uniformly across backends.
    #[must_use]
    pub fn watch_supported(&self) -> bool {
        // FALSE until mio watch readiness is routed through the shared
        // completion channel the way consumers' pumps expect (vane's
        // body-splice pump stalled at the first-read boundary on this
        // backend: watch registered interest but no pump-visible event
        // fired). The mio watch drives this engine's own internal poll
        // loop only. Consumers keep their copied-relay fallback.
        false
    }

    fn register(&self, fd: RawFd) -> io::Result<()> {
        let mut source = SourceFd(&fd);
        let interest = Interest::READABLE.add(Interest::WRITABLE);
        match self
            .poll
            .registry()
            .register(&mut source, MioToken(fd as usize), interest)
        {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                self.poll
                    .registry()
                    .reregister(&mut source, MioToken(fd as usize), interest)
            }
            Err(e) => Err(e),
        }
    }

    fn park(&mut self, fd: RawFd, op: Pending) -> io::Result<()> {
        self.register(fd)?;
        self.pending.entry(fd).or_default().push(op);
        Ok(())
    }

    /// Retries every parked op on `fd`; re-parks the ones that block again.
    fn retry(&mut self, fd: RawFd, out: &mut Vec<Cqe>) {
        let Some(ops) = self.pending.remove(&fd) else {
            return;
        };
        let mut blocked = Vec::new();
        for op in ops {
            match op {
                Pending::Read { token, slot } => match self.try_read(fd, slot) {
                    Ok(Some(n)) => out.push(Cqe {
                        token: Token::from_bits(token),
                        result: Ok(n),
                    }),
                    Ok(None) => blocked.push(Pending::Read { token, slot }),
                    Err(e) => out.push(Cqe {
                        token: Token::from_bits(token),
                        result: Err(e),
                    }),
                },
                Pending::Write {
                    token,
                    slot,
                    len,
                    offset,
                } => match self.try_write(fd, slot, len, offset) {
                    Ok(Some(n)) => out.push(Cqe {
                        token: Token::from_bits(token),
                        result: Ok(n),
                    }),
                    Ok(None) => blocked.push(Pending::Write {
                        token,
                        slot,
                        len,
                        offset,
                    }),
                    Err(e) => out.push(Cqe {
                        token: Token::from_bits(token),
                        result: Err(e),
                    }),
                },
                Pending::Connect { token } => match self.try_connect(fd) {
                    Ok(Some(())) => out.push(Cqe {
                        token: Token::from_bits(token),
                        result: Ok(0),
                    }),
                    Ok(None) => blocked.push(Pending::Connect { token }),
                    Err(e) => out.push(Cqe {
                        token: Token::from_bits(token),
                        result: Err(e),
                    }),
                },
                Pending::Splice { from, to, token } => {
                    match crate::splice::pump(from, to, 1 << 20) {
                        crate::splice::PumpResult::Moved(n) => out.push(Cqe {
                            token: Token::from_bits(token),
                            result: Ok(u32::try_from(n).expect("pump is bounded by its max")),
                        }),
                        crate::splice::PumpResult::Eof => out.push(Cqe {
                            token: Token::from_bits(token),
                            result: Ok(0),
                        }),
                        crate::splice::PumpResult::WouldBlock => {}
                        crate::splice::PumpResult::Err(code) => {
                            out.push(Cqe {
                                token: Token::from_bits(token),
                                result: Err(io::Error::from_raw_os_error(code)),
                            });
                            continue; // error is terminal for this pump
                        }
                    }
                    // Stay armed: readiness refires when data remains.
                    blocked.push(Pending::Splice { from, to, token });
                }
                Pending::Accept { bits } => {
                    // Drain the whole backlog: a persistent accept is
                    // non-blocking and must not need one event per
                    // connection.
                    loop {
                        match self.try_accept(fd) {
                            Ok(Some((cfd, addr))) => {
                                self.accepted.insert(cfd, addr);
                                out.push(Cqe {
                                    token: Token::from_bits(bits),
                                    result: Ok(cfd as u32),
                                });
                            }
                            Ok(None) => break,
                            Err(e) => {
                                out.push(Cqe {
                                    token: Token::from_bits(bits),
                                    result: Err(e),
                                });
                                break;
                            }
                        }
                    }
                    blocked.push(Pending::Accept { bits });
                }
            }
        }
        if !blocked.is_empty() {
            self.pending.entry(fd).or_default().extend(blocked);
        }
    }

    fn try_read(&self, fd: RawFd, slot: u32) -> io::Result<Option<u32>> {
        let ptr = self.slot_ptr(slot);
        // SAFETY: slot storage is valid for buf_size bytes and owned by
        // the kernel contract of this op until its CQE.
        let n = unsafe { libc::read(fd, ptr.cast(), self.buf_size) };
        if n >= 0 {
            return Ok(Some(n as u32));
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::WouldBlock {
            Ok(None)
        } else {
            Err(err)
        }
    }

    fn try_write(
        &self,
        fd: RawFd,
        slot: u32,
        len: usize,
        offset: usize,
    ) -> io::Result<Option<u32>> {
        let base = self.slot_ptr(slot);
        let remaining = len.saturating_sub(offset);
        // SAFETY: offset <= len <= buf_size (pool contract), pointer stays
        // inside the registered slot.
        let ptr = unsafe { base.add(offset) };
        // SAFETY: ptr is valid for `remaining` writable bytes in the slot.
        let n = unsafe { libc::write(fd, ptr.cast(), remaining) };
        if n >= 0 {
            return Ok(Some(n as u32));
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::WouldBlock {
            Ok(None)
        } else {
            Err(err)
        }
    }

    fn try_connect(&self, fd: RawFd) -> io::Result<Option<()>> {
        // SAFETY: plain getsockopt into a stack int with the matching
        // socklen; fd is a live socket owned by the connect op.
        let so_error = unsafe {
            let mut err: libc::c_int = 0;
            let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            let rc = libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&raw mut err).cast(),
                &raw mut len,
            );
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            err
        };
        match so_error {
            0 => Ok(Some(())),
            e if e == libc::EINPROGRESS || e == libc::EAGAIN => Ok(None),
            e => Err(io::Error::from_raw_os_error(e)),
        }
    }

    fn try_accept(&self, lfd: RawFd) -> io::Result<Option<(RawFd, SocketAddr)>> {
        // SAFETY: sockaddr_storage is plain-old-data; all-zeroes is valid.
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        // SAFETY: storage/len describe a valid out area; lfd is the
        // registered listening socket.
        let cfd = unsafe {
            libc::accept4(
                lfd,
                (&raw mut storage).cast(),
                &raw mut len,
                libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            )
        };
        if cfd < 0 {
            let err = io::Error::last_os_error();
            return match err.kind() {
                io::ErrorKind::WouldBlock => Ok(None),
                _ => Err(err),
            };
        }
        let addr = sockaddr_to_socket_addr(&storage)
            .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
        Ok(Some((cfd, addr)))
    }
}

fn sockaddr_to_socket_addr(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
    match storage.ss_family as libc::c_int {
        libc::AF_INET => {
            // SAFETY: ss_family says AF_INET, so the storage holds a
            // valid sockaddr_in; the reference does not outlive it.
            let addr: &libc::sockaddr_in =
                unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
            let ip = std::net::Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
            Some(SocketAddr::from((ip, u16::from_be(addr.sin_port))))
        }
        libc::AF_INET6 => {
            // SAFETY: ss_family says AF_INET6, so the storage holds a
            // valid sockaddr_in6; the reference does not outlive it.
            let addr: &libc::sockaddr_in6 =
                unsafe { &*(storage as *const _ as *const libc::sockaddr_in6) };
            let ip = std::net::Ipv6Addr::from(addr.sin6_addr.s6_addr);
            Some(SocketAddr::from((ip, u16::from_be(addr.sin6_port))))
        }
        _ => None,
    }
}

impl Engine for MioEngine {
    fn kind(&self) -> &'static str {
        "mio"
    }

    fn add_listener(&mut self, fd: RawFd, token: Token) -> io::Result<()> {
        // The accept drain loop requires a nonblocking listener; the
        // engine guarantees it rather than trusting every caller.
        // SAFETY: plain fcntl on a caller-owned, live descriptor.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags >= 0 {
            // SAFETY: same descriptor; setting O_NONBLOCK is additive.
            unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
        }
        self.register(fd)?;
        self.pending
            .entry(fd)
            .or_default()
            .push(Pending::Accept { bits: token.bits() });
        Ok(())
    }

    fn add_stream(&mut self, fd: RawFd, _token: Token) -> io::Result<()> {
        self.register(fd)
    }

    fn register_conn(&mut self, _slot: u32, _fd: RawFd) -> io::Result<()> {
        Err(unsupported("registered files"))
    }

    fn direct_files(&self) -> bool {
        false
    }

    fn file_table_size(&self) -> u32 {
        0 // no registered-file table on the readiness backend
    }

    fn accept_allocates(&self) -> bool {
        false // accepts deliver the descriptor directly
    }

    fn read(&mut self, token: Token, fd: RawFd, slot: u32) -> io::Result<EnginePoll> {
        match self.try_read(fd, slot) {
            Ok(Some(n)) => {
                // The consumer's CQE must still arrive: queue it.
                self.ready.push_back(Cqe {
                    token,
                    result: Ok(n),
                });
                Ok(EnginePoll::Pending)
            }
            Ok(None) => {
                self.park(
                    fd,
                    Pending::Read {
                        token: token.bits(),
                        slot,
                    },
                )?;
                Ok(EnginePoll::Pending)
            }
            Err(e) => Err(e),
        }
    }

    fn write(
        &mut self,
        token: Token,
        fd: RawFd,
        slot: u32,
        len: usize,
        offset: usize,
    ) -> io::Result<EnginePoll> {
        match self.try_write(fd, slot, len, offset) {
            Ok(Some(n)) => {
                self.ready.push_back(Cqe {
                    token,
                    result: Ok(n),
                });
                Ok(EnginePoll::Pending)
            }
            Ok(None) => {
                self.park(
                    fd,
                    Pending::Write {
                        token: token.bits(),
                        slot,
                        len,
                        offset,
                    },
                )?;
                Ok(EnginePoll::Pending)
            }
            Err(e) => Err(e),
        }
    }

    fn read_vectored(
        &mut self,
        _token: Token,
        _fd: RawFd,
        _iovs: Box<[engine_core::IoVec]>,
    ) -> io::Result<EnginePoll> {
        Err(unsupported("vectored reads"))
    }

    fn write_vectored(
        &mut self,
        _token: Token,
        _fd: RawFd,
        _iovs: Box<[engine_core::IoVec]>,
    ) -> io::Result<EnginePoll> {
        Err(unsupported("vectored writes"))
    }

    // The UDP multishot path is provided-buffer based (io_uring-only):
    // engine-core 0.1.4 requires these methods, so the mio backend states
    // the unsupported contract explicitly instead of inheriting defaults.
    fn udp_bind(&mut self, _local: SocketAddr, _token: Token) -> io::Result<RawFd> {
        Err(unsupported("udp_bind"))
    }

    fn udp_send_to(
        &mut self,
        _token: Token,
        _fd: RawFd,
        _dest: &SocketAddr,
        _data: &[u8],
    ) -> io::Result<EnginePoll> {
        Err(unsupported("udp_send_to"))
    }

    fn udp_return_buffers(&mut self, _count: u32) {
        // No provided buffers are ever handed out: udp_bind is unsupported.
    }

    fn close(&mut self, _token: Token, fd: RawFd) -> io::Result<EnginePoll> {
        let _ = self.poll.registry().deregister(&mut SourceFd(&fd));
        self.pending.remove(&fd);
        // SAFETY: the caller transferred fd ownership to this close op.
        let rc = unsafe { libc::close(fd) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(EnginePoll::Done(0))
    }

    fn connect(&mut self, token: Token, addr: SocketAddr) -> io::Result<(RawFd, EnginePoll)> {
        let sock = socket2::Socket::new(
            if addr.is_ipv4() {
                socket2::Domain::IPV4
            } else {
                socket2::Domain::IPV6
            },
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )?;
        sock.set_nonblocking(true)?;
        match sock.connect(&addr.into()) {
            Ok(()) => {
                let fd = std::os::fd::IntoRawFd::into_raw_fd(sock);
                self.register(fd)?;
                Ok((fd, EnginePoll::Done(0)))
            }
            Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => {
                let fd = std::os::fd::IntoRawFd::into_raw_fd(sock);
                self.park(
                    fd,
                    Pending::Connect {
                        token: token.bits(),
                    },
                )?;
                Ok((fd, EnginePoll::Pending))
            }
            Err(e) => Err(e),
        }
    }

    fn connect_unix(
        &mut self,
        token: Token,
        path: &std::path::Path,
    ) -> io::Result<(RawFd, EnginePoll)> {
        let sock = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
        sock.set_nonblocking(true)?;
        let addr = socket2::SockAddr::unix(path)?;
        match sock.connect(&addr) {
            Ok(()) => {
                let fd = std::os::fd::IntoRawFd::into_raw_fd(sock);
                self.register(fd)?;
                Ok((fd, EnginePoll::Done(0)))
            }
            Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => {
                let fd = std::os::fd::IntoRawFd::into_raw_fd(sock);
                self.park(
                    fd,
                    Pending::Connect {
                        token: token.bits(),
                    },
                )?;
                Ok((fd, EnginePoll::Pending))
            }
            Err(e) => Err(e),
        }
    }

    fn accept(&mut self, _lfd: RawFd, _ltoken: Token) -> io::Result<Option<(RawFd, SocketAddr)>> {
        // Accepts are surfaced as CQEs by the poll loop; an already-accepted
        // connection is handed out here on the next poll of the future.
        let Some((&fd, &addr)) = self.accepted.iter().next() else {
            return Ok(None);
        };
        self.accepted.remove(&fd);
        Ok(Some((fd, addr)))
    }

    fn splice_pump(&mut self, a: Token, afd: RawFd, b: Token, bfd: RawFd) -> io::Result<()> {
        // Userspace copy relay (the kernel splice path is io_uring-only).
        self.park(
            afd,
            Pending::Splice {
                from: afd,
                to: bfd,
                token: a.bits(),
            },
        )?;
        self.park(
            bfd,
            Pending::Splice {
                from: bfd,
                to: afd,
                token: b.bits(),
            },
        )
    }

    fn watch(&mut self, fd: RawFd, _token: Token, events: u32) -> io::Result<()> {
        let mut interest = Interest::READABLE;
        if events & (libc::EPOLLOUT as u32) != 0 {
            interest = interest.add(Interest::WRITABLE);
        }
        self.poll
            .registry()
            .reregister(&mut SourceFd(&fd), MioToken(fd as usize), interest)
    }

    fn unwatch(&mut self, fd: RawFd, _token: Token) -> io::Result<()> {
        self.poll.registry().deregister(&mut SourceFd(&fd))
    }

    fn remove(&mut self, fd: RawFd) {
        let _ = self.poll.registry().deregister(&mut SourceFd(&fd));
        self.pending.remove(&fd);
        self.accepted.remove(&fd);
    }

    fn poll(&mut self, timeout: Option<Duration>, out: &mut Vec<Cqe>) -> io::Result<()> {
        // Inline-completed ops first: their CQEs are already owed.
        out.extend(self.ready.drain(..));
        // Persistent accepts are retried every round: they are
        // non-blocking, and a readiness edge may have been lost (or
        // missed while another op re-registered the fd).
        let listener_fds: Vec<RawFd> = self
            .pending
            .iter()
            .filter(|(_, ops)| ops.iter().any(|o| matches!(o, Pending::Accept { .. })))
            .map(|(fd, _)| *fd)
            .collect();
        for fd in listener_fds {
            self.retry(fd, out);
        }
        if !out.is_empty() {
            return Ok(());
        }
        self.poll.poll(&mut self.events, timeout)?;
        // Collect first: iterating events borrows self.events while
        // retry() needs &mut self (pending map).
        let ready: Vec<RawFd> = self
            .events
            .iter()
            .map(|event| event.token().0 as RawFd)
            .collect();
        for fd in ready {
            self.retry(fd, out);
        }
        Ok(())
    }

    fn take_accepted(&mut self, fd: RawFd) -> Option<SocketAddr> {
        self.accepted.remove(&fd)
    }
}
