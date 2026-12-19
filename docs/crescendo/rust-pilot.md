# Should the PVEM agent move to Rust?

**Decision proposal · 17 December 2026.** Keep the Python maintenance agent and its current CLI. Extract a small shared Python health classifier first. Pilot Rust for the short-lived read-only worker if target Linux tests show startup or concurrent memory use constrains deployment. The strongest result was avoiding repeated imports. Moving the whole maintenance engine would change far more code than this experiment measured.

## Results

This experiment covers reading a synthetic batch of node heartbeats and producing a safe subset of fields. It does not time a live agent, Proxmox request, SSH handshake, VM clone or terminal session. The dashboard row runs the actual [Node classifier](../../pvem_dashboard.py) and pays for its imports, including AI and CLI dependencies. The two small readers implement just the projection in the [experiment spec](../../benchmarks/rust-pilot/SPEC.md).

| Synthetic nodes | Implementation | Fresh median | Fresh p95 | Median peak RSS | Warm wall / batch | Warm CPU / batch, est. |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 3 | Current dashboard code | 109.72 ms | 138.56 ms | 36.28 MiB | 16.64 µs | 16.93 µs |
| 3 | Minimal Python | 18.30 ms | 25.25 ms | 12.88 MiB | 13.71 µs | 13.75 µs |
| 3 | Rust release | 2.13 ms | 2.34 ms | 1.94 MiB | 9.14 µs | 9.13 µs |
| 64 | Current dashboard code | 108.60 ms | 116.03 ms | 36.30 MiB | 292.45 µs | 299.02 µs |
| 64 | Minimal Python | 18.17 ms | 20.85 ms | 13.25 MiB | 242.13 µs | 244.08 µs |
| 64 | Rust release | 2.35 ms | 2.58 ms | 2.61 MiB | 175.53 µs | 175.60 µs |

For 64 nodes, factoring out the dashboard imports saved **90.4 ms** of fresh median time in Python. Moving from the small Python reader to Rust saved another **15.8 ms** and **10.64 MiB** of fresh peak RSS. For a running worker the same change saved about **67 µs** per batch. At one such projection per [default 15-second agent tick](../../packaging/agent.toml), the estimated CPU saving is about **0.4 CPU seconds per day** for that reader. This last figure is an extrapolation. The existing agent publishes its own status and does not necessarily compute a whole cluster projection each tick.

## What to move

| Candidate | Recommendation | Reason |
| --- | --- | --- |
| SSH forced-command reader or single-request helper | Trial a compact Rust executable beside the small Python alternative | Frequent process startup and memory per concurrent worker are the measurable advantages. Compare the entire authenticated path before changing the default. |
| Long-running health agent and dashboard | Keep Python and extract pure classification behind one shared contract | Even the current warm 64-node projection took under 0.3 ms. Keep clocks, field filtering and failure precedence consistent. |
| Snapshot validation and transport | Explore typed Rust request and outcome enums in a separate branch | Rust’s [ownership rules](https://doc.rust-lang.org/book/ch04-01-what-is-ownership.html) help manage buffer lifetimes. Grant checks, redaction, version mismatches and request replay still need explicit enforcement and tests. |
| Rollouts, operator approvals, host commands, AI session cleanup | Retain the current implementation | These paths depend on host permissions, systemd, pmxcfs, task state and cleanup ordering. We measured no speedup or safety improvement for those behaviors. |

### Cost and rollout

- Ship a separate optional helper only if needed. The [existing Debian package](../../packaging/build-deb.sh) uses architecture-independent Python. A native release needs a per-architecture build, target libc verification, signed artifacts, dependency review and rollback. Rust lists [x86_64 GNU/Linux as a Tier 1 host target](https://doc.rust-lang.org/rustc/platform-support.html). Build in CI, retain Python for existing extensions, pin dependencies and consider [vendored sources](https://doc.rust-lang.org/cargo/commands/cargo-vendor.html) for offline builds.
- A persistent Python reader can amortize imports. Compare it to a single-shot reader under realistic reconnects and memory pressure. Separate SSH, PVE API and storage latency from decoding. Measure idle memory and p95 at 1, 8 and 32 concurrent reads on a disposable Debian amd64 host.
- **Suggested decision gate.** Require complete fixture agreement, equivalent denial and expiry behavior, deterministic crash recovery, and a measured operational need. Advance Rust only if it improves end-to-end p95 by at least 20% or meets an agreed memory limit that the small Python worker misses. Treat these thresholds as proposed criteria.
- Before a canary, test invalid UTF-8, duplicate fields, limits, stale data, cancelled jobs, scope changes and revoked grants. Compare sanitized outputs in shadow mode, serve only one implementation, and revert by selecting the prior binary. Never replay a denied request through a fallback. No privileged action belongs in this experiment.

## Reproduce

From the repository root with Python 3.12 and a Rust installation with the locked crates cached, run the following inside a local build slot. The benchmark needs no service or node access.

```sh
cd benchmarks/rust-pilot
export CARGO_TARGET_DIR="$(mktemp -d)"
cargo build --release --locked --offline -j 1
python3.12 -I -B bench.py "$CARGO_TARGET_DIR/release/pvem-reader-pilot"
```

Measured on macOS 27.2.1 arm64 with CPython 3.12.15, Rust 1.100.0, release optimizations, debug stripping disabled, and [locked crates](../../benchmarks/rust-pilot/Cargo.lock). The local release binary was 598,848 bytes. The absolute memory and timing results apply to this machine.

The [harness](../../benchmarks/rust-pilot/bench.py) generates 2,225-byte and 42,243-byte JSON samples based on [Agent.publish](../../pve_maint_agent.py). A fixed clock tests the 119/120-second boundary, future skew, missing records, invalid checks, simulation, errors and failed rollout state. It compares each worker's first projection with the [actual dashboard](../../benchmarks/rust-pilot/dashboard_reader.py) on **every invocation**. All seven health states matched. The [Python](../../benchmarks/rust-pilot/reader.py) and [Rust](../../benchmarks/rust-pilot/src/main.rs) pilots assume synthetic inputs. They do not implement the complete [proposed wire protocol](protocol.md) or accept production traffic.

Each workload warms the filesystem cache once per implementation, then rotates worker order. Fresh latency includes process creation, imports, one file read, projection, output and exit over 31 processes per implementation. The p95 is nearest rank. Peak RSS is the median of those processes' individual high-water marks from wait4. The warm figures use nine processes per implementation, each doing one untimed projection and then 5,000 iterations for three nodes or 250 for 64. Each timed iteration decodes, classifies and serializes in memory. Warm wall time uses the median batch divided by loop count. Estimated CPU uses the median child user plus system time minus the fresh median CPU, divided by loop count. Scheduling noise and startup variation affect this estimate.
