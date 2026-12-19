# RP-01 · Should PVEM move its heartbeat reader to Rust?

Decide whether the site-local agent warrants a rewrite or a narrower pilot. Use a small, real work unit from the path between Agent.publish and the desktop.

1. Generate synthetic JSON for three and 64 members with eight checks each. Include both 119 and 120 second ages, the future clock tolerance, all seven health states, failed rollouts and invalid check data. Use a fixed observation time.
2. All three workers decode the same bytes, classify, select only name, health, current signature status and failed check IDs, then serialize the result on every pass. Synthetic IDs are safe to publish. Confirm agreement with the actual Python dashboard at a frozen clock before reporting any timings.
3. Compare the production dashboard classifier, a minimal standard-library Python worker and an optimized Rust worker. Separate fresh process latency and peak resident memory from warmed per-snapshot wall and CPU cost. Include Python interpreter startup in fresh measurements. Rotate worker order. Use repeated samples and record OS, CPU architecture, toolchain and inputs.
4. No privileged operations, network access, real cluster files, live credentials, or changes to the shipped agent. This is an experiment on supplied fixtures, not a new permission boundary. Document unmeasured areas, a decision rule and a rollback gate for future trials.
