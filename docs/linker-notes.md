# Linker notes

Measured 2026-12-19 on the workstation (Intel i5-9400F, 6 threads, kernel
7.3.9, rustc 1.100.1, gcc 16.2.1, GNU ld 2.47, LLD 23.1.7, mold 3.0.0).
Release profile as committed: `lto = "fat"`, `codegen-units = 1`,
`strip = true`.

## What was measured

`cargo build --release` for the library has no link step (rlib only), so the
measured links are the two real ones:

- example binary: `cargo rustc --release --example relay_pingpong -- -C link-arg=-fuse-ld=<X>`
- integration test binary: `cargo rustc --release --test integration -- -C link-arg=-fuse-ld=<X>`

The flag is applied to the final crate only, so dependencies stay shared and
each rep is one final link (fat LTO + linker). gcc is the driver. mold is
reached through an `ld.mold` shim on `PATH` (no distribution provides one
here); the execve was confirmed with strace. 5 reps per linker for the
example, 3 for the test binary; the artifact is touched between reps.
Timing is `date +%s%N` around the cargo call (`/usr/bin/time` is not
installed on this host).

## Wall time, feed-class (label: machine-dependent, shared host)

| linker | example link, median (min..max) | test link, median (min..max) |
|---|---|---|
| ld.bfd | 11.4 s (3.3 .. 57.8) | 8.4 s (8.0 .. 8.7) |
| ld.lld | 3.8 s (3.4 .. 15.4) | 9.0 s (8.8 .. 9.0) |
| mold   | 3.4 s (3.2 .. 19.5) | 19.4 s (11.1 .. 135.6) |

These numbers are feed-class, not benchmarks: the 6-thread host runs other
cargo builds from other sessions, and the spread within one linker (up to
17x) is larger than any difference between linkers. Fat LTO dominates the
link step, so the linker's own share is small. The honest reading: no
linker shows a reliable wall-time win, and mold's test-link numbers are
worse, not better.

## Binary size, deterministic

| linker | example | test |
|---|---|---|
| ld.bfd | 332,752 | 893,920 |
| ld.lld | 327,760 | 885,304 |
| mold   | 328,408 | 884,168 |

lld and mold produce 1.0 to 1.5 percent smaller binaries than ld.bfd.

## Recommendation

Do not commit a linker configuration. There is no measured wall-time win to
justify it, lld/mold save only about 1 percent of binary size, and mold is
not installed on CI runners or by default anywhere. If an individual wants
faster local links, mold is a reasonable personal choice, but these numbers
cannot separate it from noise. Re-measure on an idle machine before
revisiting.
