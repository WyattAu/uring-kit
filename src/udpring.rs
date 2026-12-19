//! UDP provided-buffer rings for io_uring (kernel 5.19+).
//!
//! A UDP server wants two things from its receive path: datagrams land in
//! pre-allocated kernel-selected buffers (no per-datagram allocation), and
//! the source address is captured per datagram (sessions are keyed by
//! address). Multishot `RecvMsg` cannot do the second part reliably — the
//! kernel writes each datagram's source into the one `msghdr` submitted with
//! the op, so the addresses of queued-but-unread completions overwrite each
//! other. This module therefore pairs a **provided-buffer ring** with
//! **single-shot `RecvMsg` + `BUFFER_SELECT`**: each socket's receive op
//! pulls a buffer from the ring, the kernel writes the datagram and its
//! source address into the op's own `msghdr`, and the CQE reports which ring
//! buffer was used. The user copies out the payload, then returns the buffer
//! to the ring by advancing its tail.
//!
//! # Layout
//!
//! The ring is one allocation: the `io_uring_buf_ring` header followed by
//! `entries` × `io_uring_buf` descriptors. The payload buffers themselves
//! live in a separate contiguous slab (`buf_size` bytes each); each
//! descriptor points at its slab slice. The kernel takes buffers from the
//! ring's tail; the user re-arms consumed descriptors at the same tail and
//! bumps it — the classic producer/consumer ring with the kernel as the
//! consumer.
//!
//! # Safety contract
//!
//! - `register()` must be called before any `RecvMsg` with the ring's
//!   `bgid` is armed; `unregister()` after all such ops have completed.
//! - A descriptor returned to the ring must have had its payload fully
//!   copied out by the user (the kernel may hand it to a new datagram
//!   immediately after the tail bump).
//! - `tail` is the only user-written field in the mmap'd header; the kernel
//!   owns `head` and reads `bufs[]` at the indices it was told about.

#![allow(non_camel_case_types)]

use std::io;

const IORING_REGISTER_PBUF_RING: libc::c_int = 22;
const IORING_UNREGISTER_PBUF_RING: libc::c_int = 23;
const SYS_IO_URING_REGISTER: libc::c_long = 314; // x86_64

#[repr(C)]
#[derive(Clone, Copy)]
struct IoBufReg {
    ring_addr: u64,
    ring_entries: u32,
    bgid: u16,
    flags: u16,
    resv: [u64; 3],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IoBuf {
    addr: u64,
    len: u32,
    bid: u16,
    resv: u16,
}

/// The mmap'd ring header: `resv1(8) resv2(4) resv3(2) tail(2)` then the
/// descriptor array. The kernel reads `tail` and the descriptors; the user
/// writes them.
#[repr(C)]
struct IoBufRingRaw {
    resv1: u64,
    resv2: u32,
    resv3: u16,
    tail: u16,
    // the descriptors follow at the offset 16
}

/// A provided-buffer ring for UDP receives: the descriptors plus the
/// payload slab. `register()` is called with the ring fd; the ring is
/// registered under `bgid`, and ops with `buf_group = bgid` +
/// `BUFFER_SELECT` consume from it.
pub struct UdpRing {
    /// the mmap'd header + descriptors
    ring: *mut IoBufRingRaw,
    ring_bytes: usize,
    ring_fd: libc::c_int,
    bgid: u16,
    /// The descriptor count (a power of two; the mask arithmetic).
    pub entries: u32,
    /// `entries - 1`: the index mask.
    pub mask: u32,
    /// The per-buffer size in bytes.
    pub buf_size: u32,
    /// the payload slab: `entries` × `buf_size`, contiguous
    slab: *mut u8,
    slab_bytes: usize,
    /// the next descriptor index to return (the ring's tail)
    tail: u32,
    registered: bool,
}

// SAFETY: the ring and the slab are owned exclusively by this struct; the
// kernel touches the header's tail region and the descriptors, the user the
// payloads. All access is single-threaded (the io_uring's own thread).
unsafe impl Send for UdpRing {}

impl UdpRing {
    /// Allocates the ring and the payload slab. `entries` should be a power
    /// of two (the mask arithmetic); 4,096 × 2 KB = 8 MB is a sane UDP
    /// starting point.
    ///
    /// # Errors
    /// The mmap or the allocation failure.
    pub fn new(entries: u32, buf_size: u32) -> io::Result<Self> {
        let entries = entries.max(1);
        let slab_bytes = entries as usize * buf_size as usize;
        // SAFETY: anonymous private mmap for the payload slab; the
        // descriptor ring is allocated by the KERNEL at registration
        // (kernel 6.8 does not accept user-provided ring memory — the
        // user-memory mode landed later) and is mmapped from the io_uring
        // instance after the register call.
        let slab = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                slab_bytes,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_POPULATE,
                -1,
                0,
            )
        };
        if slab == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            ring: std::ptr::null_mut(),
            ring_bytes: 0,
            ring_fd: -1,
            bgid: 0,
            entries,
            mask: entries - 1,
            buf_size,
            slab: slab.cast::<u8>(),
            slab_bytes,
            tail: 0,
            registered: false,
        })
    }

    /// Registers the ring with the io_uring instance under `bgid`.
    /// Must be called before any op referencing `bgid` is armed.
    ///
    /// # Errors
    /// The registration syscall failure (the kernel < 5.19: ENOSYS; the
    /// bad table size: EINVAL; the duplicate bgid: EBUSY).
    ///
    /// # Safety
    /// `ring_fd` must be a live io_uring instance fd.
    pub unsafe fn register(&mut self, ring_fd: libc::c_int, bgid: u16) -> io::Result<()> {
        // Kernel 6.8: the ring_addr field is not used — the kernel
        // allocates the ring; the user mmaps it from the instance below
        // (IORING_OFF_PBUF_RING | bgid << IORING_OFF_PBUF_SHIFT).
        let reg = IoBufReg {
            ring_addr: 0,
            ring_entries: self.entries,
            bgid,
            flags: 0,
            resv: [0; 3],
        };
        // SAFETY: the fd is live, the reg struct is valid, the count is 1.
        let ret = unsafe {
            libc::syscall(
                SYS_IO_URING_REGISTER,
                ring_fd,
                IORING_REGISTER_PBUF_RING,
                &reg as *const IoBufReg,
                1usize,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the offset encodes the PBUF-ring mode and the bgid; the
        // mapping size is the header + the descriptor table (page-rounded).
        let ring_bytes =
            ((16 + self.entries as usize * std::mem::size_of::<IoBuf>()) + 4095) & !4095;
        let pbuf_off = (0x8000_0000u64 | ((bgid as u64) << 16)) as libc::off_t;
        // SAFETY: the fd is a live io_uring instance; the offset selects the
        // kernel-allocated pbuf ring for `bgid`; the size covers the header
        // and the descriptor table.
        let ring = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                ring_bytes,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_POPULATE,
                ring_fd,
                pbuf_off,
            )
        };
        if ring == libc::MAP_FAILED {
            // the unregister: the kernel-side ring must not leak
            // SAFETY: the fd is live and the unregister takes no argument
            // struct (the kernel drops the ring registered above).
            unsafe {
                libc::syscall(
                    SYS_IO_URING_REGISTER,
                    ring_fd,
                    IORING_UNREGISTER_PBUF_RING,
                    std::ptr::null_mut::<IoBufReg>(),
                    0usize,
                );
            }
            return Err(io::Error::last_os_error());
        }
        self.ring = ring.cast::<IoBufRingRaw>();
        self.ring_bytes = ring_bytes;
        self.ring_fd = ring_fd;
        self.bgid = bgid;
        self.registered = true;
        Ok(())
    }

    /// Arms all the descriptors: each points at its slab slice with its
    /// own index as the buffer id, and the tail is set to `entries` (the
    /// kernel consumes from the head; the user owns everything up to the
    /// tail).
    ///
    /// # Safety
    /// The ring must be registered (`register` succeeded).
    pub unsafe fn arm_all(&mut self) {
        if self.ring.is_null() {
            return; // not registered: nothing to arm (never deref null)
        }
        // SAFETY: the descriptors follow the header (the arm-all init).
        let bufs = unsafe { self.ring.add(1) as *mut IoBuf };
        for i in 0..self.entries {
            // SAFETY: the index is within the descriptor table and the slab
            // offset is within the payload region.
            unsafe {
                let e = bufs.add(i as usize);
                (*e).addr = self.slab.add(i as usize * self.buf_size as usize) as u64;
                (*e).len = self.buf_size;
                (*e).bid = i as u16;
                (*e).resv = 0;
            }
        }
        // SAFETY: the header is mmap'd and owned.
        unsafe {
            (*self.ring).tail = self.entries as u16;
        }
        self.tail = self.entries;
    }

    /// The pointer and the usable length of the buffer `bid` (the CQE's
    /// reported buffer id). The caller copies the datagram out (or parses
    /// it in place) before [`UdpRing::return_bufs`].
    ///
    /// # Safety
    /// The buffer must not be returned yet (the tail not advanced past it).
    pub unsafe fn buf_ptr(&self, bid: u32, len: usize) -> (*const u8, usize) {
        if self.slab.is_null() {
            return (std::ptr::null(), 0);
        }
        let off = (bid as usize & self.mask as usize) * self.buf_size as usize;
        // SAFETY: the offset is within the slab.
        (
            unsafe { self.slab.add(off) },
            len.min(self.buf_size as usize),
        )
    }

    /// Returns `count` consumed buffers to the ring: the descriptors at
    /// the tail are (re)initialised and the tail advances. Call once per
    /// poll batch with the total datagrams consumed.
    ///
    /// # Safety
    /// The ring must be registered; the payloads of the returned buffers
    /// must have been fully copied out (the kernel may overwrite them at
    /// any point after this call).
    pub unsafe fn return_bufs(&mut self, count: u32) {
        if count == 0 || self.ring.is_null() {
            return; // not registered
        }
        // SAFETY: the descriptors follow the header.
        let bufs = unsafe { self.ring.add(1) as *mut IoBuf };
        for i in 0..count {
            let idx = (self.tail as usize + i as usize) & self.mask as usize;
            // SAFETY: the index is within the descriptor table and the slab
            // offset is within the payload region.
            unsafe {
                let e = bufs.add(idx);
                (*e).addr = self.slab.add(idx * self.buf_size as usize) as u64;
                (*e).len = self.buf_size;
                (*e).bid = idx as u16;
                (*e).resv = 0;
            }
        }
        // the tail free-runs (mod 2^16 in the kernel's u16 field); the mask
        // applies to the DESCRIPTOR indices only
        self.tail = self.tail.wrapping_add(count);
        // SAFETY: the header is mmap'd and owned.
        unsafe {
            (*self.ring).tail = self.tail as u16;
        }
    }

    /// Whether the ring is registered and usable.
    pub fn is_registered(&self) -> bool {
        self.registered
    }

    /// The buffer group id (for the ops' `buf_group`).
    pub fn bgid(&self) -> u16 {
        self.bgid
    }
}

impl Drop for UdpRing {
    fn drop(&mut self) {
        if self.registered && self.ring_fd >= 0 {
            // SAFETY: the ring fd is the live instance the ring was
            // registered with; the unregister is best-effort (the close
            // cleans up anyway).
            // SAFETY: the ring fd is live, the args are valid.
            unsafe {
                libc::syscall(
                    SYS_IO_URING_REGISTER,
                    self.ring_fd,
                    IORING_UNREGISTER_PBUF_RING,
                    std::ptr::null_mut::<IoBufReg>(),
                    0usize,
                );
            }
        }
        // SAFETY: the mmaps are owned and valid here.
        // SAFETY: the mmaps are owned and valid here.
        unsafe {
            libc::munmap(self.slab.cast::<libc::c_void>(), self.slab_bytes);
            libc::munmap(self.ring.cast::<libc::c_void>(), self.ring_bytes);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arm_and_return_cycle() {
        use std::os::fd::AsRawFd;
        // The arm/return writes the kernel-shared header: it needs a real
        // registered ring (the previous version armed an unregistered one
        // and segfaulted on the null mapping).
        let uring = io_uring::IoUring::new(4).expect("io_uring");
        let mut ring = UdpRing::new(64, 2048).expect("ring");
        // SAFETY: `uring` is a live io_uring instance for the whole test
        // (dropped after `ring`, so the fd outlives the registration).
        if unsafe { ring.register(uring.as_raw_fd(), 1) }.is_err() {
            return; // kernel without IORING_REGISTER_PBUF_RING
        }
        assert_eq!(ring.entries, 64);
        assert_eq!(ring.mask, 63);
        // SAFETY: the ring is registered above.
        unsafe { ring.arm_all() };
        // the buffers: the payload pointers land in the slab
        // SAFETY: the buffers are armed and not yet returned.
        let (p0, l0) = unsafe { ring.buf_ptr(0, 100) };
        assert_eq!(l0, 100);
        // SAFETY: as above.
        let (p1, _) = unsafe { ring.buf_ptr(1, 100) };
        assert_eq!(p1 as usize - p0 as usize, 2048);
        // the tail wraps: the return of 10 buffers advances 10
        // SAFETY: the returned buffers' payloads are no longer read here.
        unsafe { ring.return_bufs(10) };
        assert_eq!(ring.tail, 74);
        // the return of the rest: the tail free-runs (128 = 64 + 10 + 54;
        // the descriptor indices masked into the table)
        // SAFETY: as above.
        unsafe { ring.return_bufs(54) };
        assert_eq!(ring.tail, 128);
        // the bid mask: the bid 65 clamps to the entry 1
        // SAFETY: the buffers are armed; nothing is returned past them.
        let (p65, _) = unsafe { ring.buf_ptr(65, 50) };
        // SAFETY: as above.
        let (p1, _) = unsafe { ring.buf_ptr(1, 50) };
        assert_eq!(p65, p1);
    }

    #[test]
    fn sizes_fit_the_layout() {
        // the header: resv1(8) resv2(4) resv3(2) tail(2) = 16, then the
        // descriptors (16 bytes each)
        assert_eq!(std::mem::size_of::<IoBuf>(), 16);
    }
}
