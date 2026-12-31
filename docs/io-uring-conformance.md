# io_uring conformance checklist

Evidence-based audit of uring-kit against the estate IO-lane rules for
kernel-IO loops (io_uring lane: completion-based ops, registered buffers,
batched submission, no blocking calls in the loop). The uring-kit column is
filled from `grep -rn "register_buf|IoBuf|raw_buf|SQPOLL|submit" src` on this
checkout (2026-12-31). Sibling consumers were **not** audited here.

| # | Requirement | uring-kit evidence | vane | pgrust | uring-http-kit |
|---|---|---|---|---|---|
| 1 | Registered buffers (`ReadFixed`/`WriteFixed`, `IORING_REGISTER_BUFFERS`) | ✅ `src/lib.rs:12-13` — "optional `SQPOLL`, fixed registered buffers: `ReadFixed`/`WriteFixed` straight into" registered memory; `src/probe.rs:158` `supports_registered_buffers()` capability probe | ✅ `crates/vane-kernel/src/engine/uring.rs:146` — `ring.submitter().register_buffers(&iovecs)`; `:1-2` "one ring per worker, fixed registered buffers" | not-found (grep set; `register_buffer` hits in `backend/access/transam/generic_xlog/src/lib.rs:98` are WAL page-buffer registration, not io_uring) | ⚠️ deliberately **un**registered: `server/src/loop_.rs:66` "fixed per-connection receive buffer (unregistered; stable address)", `:410` "unregistered vectored read into the connection's own stable buffer" |
| 2 | Completion-based recv/write (results observed from CQ, not POSIX retvals) | ✅ `src/lib.rs:63` — "submits an operation with a `Token`"; `src/udpring.rs:7` — kernel writes each datagram's source into the one `msghdr` submitted (recvmsg multipacket reuse via completions) | ✅ `crates/vane-kernel/src/engine/uring.rs:163` "Queues an SQE (no syscall); `poll` batches the submit" — CQ-driven poll loop; `:178` `self.ring.submit()` | partial: uring prefetch lane exists behind an aio seam — `crates/_support/seams_init/src/lib.rs:331` `aio_uring::init_seams()`, `crates/_support/types/types_storage/src/aio.rs:82` "the pgaio engine and the divergent uring prefetch lane"; per-op completion evidence not grepped in this pass | ✅ `server/src/loop_.rs:409` `submit_read`, `:435` `submit_write_front` — submission queue only; results drained in the loop (`:260-267`, `:360`) |
| 3 | Batched submission (SQ batching, bounded full-SQ behavior) | ✅ `src/lib.rs:91` — "On a full SQ the loop submits and retries, so no entry is [dropped]"; `src/uring.rs:37` — `COOP_TASKRUN` (completions do not IPI the submitter) | ✅ `crates/vane-kernel/src/engine/uring.rs:163` — SQE queued with no syscall, `poll` batches the submit; `:178` submit only when needed; SQPOLL optional per `:1-2` | not-found | partial: SQPOLL batching env-gated — `server/src/loop_.rs:126-129` `URING_SQPOLL=1` (+`URING_COOP`/`ISSUER`/`DEFER`); userspace batching not evidenced |
| 4 | No blocking calls in the event loop | ⚠️ docs-level evidence only: `src/lib.rs:121` — work runs on "the submitting thread, or via the SQPOLL kernel thread"; no blocking-call grep hit, but a runtime audit (strace / code walk per submit path) was **not** performed in this pass | not-found in grep set — needs per-submit-path code walk (vane also ships a parallel mio engine `crates/vane-kernel/src/engine/mio_engine.rs:117`, out of io_uring scope) | not-found | not-found — needs per-submit-path code walk |
| 5 | Registered / fixed fds (`IORING_REGISTER_FILES`) | ✅ docs-level: `src/lib.rs:12-13` — "fixed" fd/buffer scheme in the `UringEngine` description; runtime verification of `register_files` usage not separately grepped in this pass | not-found (`register_buffers` yes at `uring.rs:146`; `register_files` no grep hit) | not-found | not-found |
| 6 | Kernel capability probing before feature use | ✅ `src/probe.rs:75` `ring.submitter().register_probe(&mut uprobe)`; `src/probe.rs:55-177` — SQPOLL availability cached `OnceLock`, kernel-version table (`probe.rs:6-17`) | partial: `uring.rs:120` documents probing intent — "Ring creation or registration failure (e.g., SQPOLL denied for the [kernel])" handled as error path; no `register_probe` hit | not-found | partial: env-var feature gates (`loop_.rs:126-129`) are operator-supplied, not kernel-probed |

## Method & limits

- Greps run: `grep -rn "register_buf\|IoBuf\|raw_buf\|SQPOLL\|submit" src`
  plus targeted `registered|fixed|probe` passes. Evidence above is grep hits
  plus module docs (`//!`), read as excerpts — not a full code walk.
- Rows 4–5 are marked ⚠️ where evidence is documentation rather than a
  verified code path; upgrading them to ✅ needs a per-submit-path audit.
- vane / pgrust / uring-http-kit columns are placeholders: mark them from the
  same grep set before relying on this table for a conformance claim.
