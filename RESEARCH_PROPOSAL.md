# ContractGuard: Low-Compute, Hardware-Independent Research Blueprint

**Topic:** Confidential Computing and Security  
**Target Environment:** WSL2 Ubuntu 22.04 (`gcc 11.4.0`, `make`, `Python 3.10.12`) — **Zero TEE hardware, zero VMs, < 20 MB RAM, < 5s full evaluation runtime**

---

## 1. Locked-In Direction (Why This Costs Almost Zero Compute)

Instead of booting heavyweight QEMU Confidential VMs or running multi-hour symbolic-execution / fuzzing pipelines:
- **Confidential Boundary Model:** Two lightweight Linux user-space processes communicate across a **64 KB POSIX shared-memory bounce region** (`shm_open` + `mmap`):
  1. **Trusted Confidential Workload Process** (runs unmodified C benchmark routines linked against `ContractGuard` inside private process memory).
  2. **Untrusted Host Proxy Process** (executes host-side POSIX syscalls on behalf of the trusted workload, with an optional **Adversarial Fault Injector** mode).
- **Compute Footprint:**
  - Compiles in **< 1 second** via `gcc -O2`.
  - Uses **< 20 MB RAM** total.
  - Executes all **6 deterministic + concurrent TOCTOU attacks** and **10,000+ syscall microbenchmarks** in **under 5 seconds**.
- **Hardware-Agnostic Validity:** Hardware TEEs (Intel TDX, AMD SEV-SNP, SGX) protect *RAM confidentiality/integrity*, whereas Iago and bounce-buffer TOCTOU attacks exploit the *software ABI boundary* across shared memory. Our isolated two-process shared-memory testbed faithfully models that exact ABI without requiring physical EPYC/Xeon TEE servers.

---

## 2. Novel Methodology Summary

### 2.1 Copy-Once Bounce Semantics (TOCTOU / Double-Fetch Defense)
1. **Copy-In Once:** Read the untrusted response header and up to `requested_len` payload bytes from shared memory (`shm`) into a **private buffer** in a single bounded pass.
2. **Validate Private Copy Only:** Run all invariant checks strictly on the private copy; never re-read shared memory for that syscall.

### 2.2 Lightweight Stateful Boundary Contracts (Multi-Step Iago Defense)
Each syscall category is governed by a compact private shadow state table:
1. **FD Lifecycle FSM:** Tracks `UNALLOCATED -> OPEN(flags, offset) -> CLOSED` to block FD-confusion, read/write mode violations, and use-after-close injection.
2. **Virtual Memory Interval Table (`mmap`/`munmap`):** Tracks all private/protected address ranges and rejects any host-returned `mmap` address that overlaps trusted memory or overflows `addr + len`.
3. **Monotonic Clock & Entropy Health Guard:** Enforces monotonic `CLOCK_MONOTONIC` progression (blocking time-rollback attacks) and validates `getrandom` length/non-degeneracy (rejecting all-zero or repeated blocks).
4. **Optional Block Integrity (FNV/HMAC-SHA256):** Optional per-block tag verification for untrusted storage reads/writes to measure cryptographic integrity cost vs. contract-only cost.

---

## 3. Experimental Matrix (3 Baselines × 6 Attacks + Latency Benchmarks)

### Baselines
- **Baseline A (Unprotected Proxy):** Forwards responses directly from shared memory with no validation.
- **Baseline B (Stateless Shim):** Performs standard per-call bounds checks (`0 <= ret <= count`, `addr != MAP_FAILED`) directly on shared-memory fields (vulnerable to cross-call Iago & concurrent TOCTOU).
- **Baseline C (`ContractGuard`):** Copy-Once Bounce Marshaller + Stateful FSM Contracts.

### Adversarial Attack Suite
| ID | Attack | Host Behavior | Expected Result (A / B / C) |
| :--- | :--- | :--- | :--- |
| **ATK-1** | Over-Return `read()` Iago | Returns `ret > count` | Vuln / Blocked / **Blocked** |
| **ATK-2** | Overlapping `mmap()` Iago | Returns address inside trusted heap | Vuln / Vuln / **Blocked** |
| **ATK-3** | FD-Confusion / Mode Violation | Swaps FD or allows write on `O_RDONLY` | Vuln / Vuln / **Blocked** |
| **ATK-4** | Time-Rollback (`clock_gettime`) | Steps clock backward across calls | Vuln / Vuln / **Blocked** |
| **ATK-5** | Weak/Repeated `getrandom()` | Returns zeroed or repeated entropy block | Vuln / Vuln / **Blocked** |
| **ATK-6** | Concurrent SHM Double-Fetch | Host `pthread` mutates `hdr.len` mid-check | Vuln / Vuln / **Blocked** |

### Lightweight Benchmarks
1. **Microbenchmarks:** Per-syscall median, p95, and p99 latency ($\mu$s) for `read`, `write`, `mmap`, `clock_gettime`, `getrandom` (10,000 iterations each).
2. **Macrobenchmark (Lightweight):** Pure-C Key-Value / Log-Store transaction throughput (10,000 mixed `put`/`get`/timestamped audit ops across the boundary) — zero external heavy DB cluster needed.
3. **TCB Footprint:** Exact LoC via `wc -l` / `cloc` showing `ContractGuard` stays under ~1,500 LoC.

---

## 4. IEEE/ACM Paper Structure (6–8 Pages)
1. **Introduction** — TEE memory protection vs. untrusted syscall boundary gap.
2. **Background & Threat Model** — Trusted TCB vs. malicious host OS/hypervisor; out-of-scope physical/DoS vectors.
3. **Literature Review & Gap Analysis** — 5 thematic pillars + synthesis table (`references.bib`).
4. **`ContractGuard` Design** — Copy-Once semantics + 3 core stateful contracts.
5. **Implementation** — Lightweight POSIX shared-memory boundary + Adversarial Host Fault Injector.
6. **Evaluation** — Attack block rate (Table), micro-latency breakdown (Bar/CDF plot), macro-throughput overhead, TCB LoC.
7. **Limitations, Future Work & Conclusion** — Porting to Gramine/Kata CoCo or real SEV-SNP/TDX guests.
