# ContractGuard

**ContractGuard** is a lightweight C runtime verifier for Confidential Computing boundaries. It protects trusted workloads from a malicious host operating system or hypervisor by combining **copy-once shared-memory handling** with **stateful system call contracts**, all inside **834 lines of C**.

Hardware Trusted Execution Environments (TEEs) such as Intel SGX, Intel TDX, AMD SEV-SNP, and ARM CCA encrypt a program's RAM so the host cannot read private memory directly. Even so, a confidential program still has to ask the untrusted host for basic OS services like reading files, mapping memory, reading the clock, and getting random bytes. Most existing wrapper shims only check one system call at a time directly in shared memory. That leaves two openings:

1. **Multi-step Iago attacks:** A lying host can return an already-open file descriptor, map memory over a trusted heap or stack address, roll the system clock backward, or return zeroed/repeated random bytes.
2. **Shared-memory TOCTOU (double-fetch) races:** A concurrent host thread can change a length field in shared memory right after the wrapper checks it and right before `memcpy` copies it.

ContractGuard closes both openings without requiring special server hardware to study or test.

---

## How ContractGuard Works

1. **Copy-Once Bounce Handling (`src/models/copy_once.c`, 44 LoC):**
   Every response header and bounded payload is copied from the 64 KB POSIX shared-memory bounce buffer into private trusted memory once using `volatile` loads and a compiler memory barrier. All later checks inspect only the private copy, so concurrent host writes to shared memory cannot cause a double-fetch overflow.

2. **Stateful Boundary Contracts (`src/models/contract_fsm.c`, 311 LoC):**
   * **File Descriptor Lifecycle:** Tracks each descriptor through `UNALLOC -> OPEN(flags, offset) -> CLOSED`. Blocks FD aliasing on `open()`, read/write mode mismatches, oversized returns, and post-close operations.
   * **Memory Mapping Intervals (`mmap` and `munmap`):** Registers private heap, stack, and verifier ranges at startup, then checks page alignment, wraparound, and overlap before accepting any host-returned mapping.
   * **Clock and Randomness Checks:** Enforces forward progression on `CLOCK_MONOTONIC` and rejects zeroed, constant-byte, or repeated 32-byte blocks from `getrandom()`.
   * **Optional Block Integrity:** Computes a private-keyed 64-bit SipHash-2-4 tag on writes and verifies it on subsequent reads.

---

## Repository Structure

```text
contractGuard/
├── Makefile                        # Build, TCB LoC counter, and experiment runner
├── RESEARCH_PROPOSAL.md            # Project design, threat model, and viva notes
├── references.bib                  # 11 peer-reviewed BibTeX citations
├── src/
│   ├── common/
│   │   ├── boundary_abi.h          # 64 KB shared-memory bounce ABI and attack modes
│   │   └── ipc_channel.{h,c}       # POSIX shm_open + mmap atomic channel
│   ├── models/                     # Trusted verifier (834 LoC total)
│   │   ├── verifier_types.h        # Model enums and verification status codes
│   │   ├── copy_once.{h,c}         # Single-pass volatile copy-once marshaller
│   │   ├── contract_fsm.{h,c}      # FD, VM interval, clock/RNG, and SipHash rules
│   │   └── boundary_client.{h,c}   # Trusted client supporting Baselines A, B, and C
│   └── host/
│       └── untrusted_proxy.{h,c}   # Untrusted host proxy + 6-attack fault injector
├── experiments/
│   ├── exp_attacks.c               # Runs ATK-1 to ATK-6 across Baselines A, B, and C
│   ├── exp_benchmarks.c            # 5,000-iter microbenchmarks + 3,000-txn workload
│   └── analyze_and_plot.py         # Generates PNG charts from outputs/*.csv
├── outputs/
│   ├── attack_results.csv          # Measured security block rates
│   ├── micro_latency.csv           # Measured median/p95/p99 syscall latencies
│   ├── macro_throughput.csv        # Measured audit-log transaction throughput
│   ├── tcb_loc.txt                 # Line count of src/models/
│   └── figures/                    # Generated 300-DPI PNG figures
└── manuscript/
    ├── ContractGuard_Manuscript.docx
    ├── paper.tex                   # IEEEtran LaTeX manuscript
    ├── paper.md                    # Markdown mirror of the paper
    └── generate_docx.py            # Script to regenerate the Word manuscript
```

---

## Usage

### Prerequisites
* **OS / Compiler:** Linux or Windows WSL2 (tested on Ubuntu 22.04 with `gcc 11.4.0`, `make`, and POSIX `-lrt -pthread`).
* **Python (for charts and Word export):** Python 3.10+ with `matplotlib` and `python-docx`.

### 1. Build and Run All Experiments
From the repository root in Linux or WSL2:

```bash
make clean && make run
```

This compiles both experiment binaries with `-O2 -Wall -Wextra -std=c11`, records the trusted verifier line count in `outputs/tcb_loc.txt`, runs the 6-attack suite (`build/exp_attacks`), and runs the micro/macro benchmarks (`build/exp_benchmarks`). All raw CSV files are saved under `outputs/`.

### 2. Generate Figures
```bash
python experiments/analyze_and_plot.py
```

This reads `outputs/*.csv` and writes three charts to `outputs/figures/`:
* `fig1_attack_block_rate.png`
* `fig2_micro_latency.png`
* `fig3_macro_throughput.png`

### 3. Regenerate the Word Manuscript (Optional)
```bash
python manuscript/generate_docx.py
```

This builds `manuscript/ContractGuard_Manuscript.docx` using the latest figures in `outputs/figures/`.

---

## Summary of Measured Results

We compare three boundary configurations on the same POSIX shared-memory channel:
* **Baseline A (Unprotected):** Direct forwarding with no validation.
* **Baseline B (Stateless Shim):** Per-call bounds checks read directly from shared memory.
* **Baseline C (ContractGuard):** Copy-once bounce handling + stateful boundary contracts.

| Attack ID | Attack Description | Trials | Baseline A | Baseline B | ContractGuard |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **ATK-1** | Over-Return `read()` Iago | 20 | 0.0% | 100.0% | **100.0%** |
| **ATK-2** | Overlapping `mmap()` Iago | 20 | 0.0% | 0.0% | **100.0%** |
| **ATK-3** | FD-Confusion / Aliasing | 20 | 0.0% | 0.0% | **100.0%** |
| **ATK-4** | Time-Rollback Attack | 20 | 0.0% | 0.0% | **100.0%** |
| **ATK-5** | Weak/Zero Entropy Attack | 20 | 0.0% | 0.0% | **100.0%** |
| **ATK-6** | Concurrent SHM Double-Fetch TOCTOU | 200 | 98.0% (4 breached) | 93.5% (13 breached) | **100.0% (0 breached)** |

Across 3,000 transactions of a multi-syscall Confidential Audit-Log Store (`clock_gettime`, `getrandom`, `write`, and `mmap/munmap`), ContractGuard (FSM) sustains **171,569.9 tx/s** (`5.83 us/txn`, adding `0.68 us/txn` or `11.6%` overhead over Baseline A), and ContractGuard with SipHash-2-4 block tags sustains **170,449.3 tx/s** (`5.87 us/txn`, `12.2%` overhead).

![Attack Block Rates](outputs/figures/fig1_attack_block_rate.png)

---

## Applications

Because ContractGuard enforces checks purely at the software boundary between trusted and untrusted memory, the same design applies directly to several real-world systems:

* **Library OS Shims for Enclaves:** Enclave runtimes such as Gramine (formerly Graphene-SGX) and Occlum forward POSIX calls out to an untrusted host kernel. Dropping copy-once marshalling and stateful FD/VM tables into their `ocall` layer closes multi-step Iago and double-fetch gaps without changing user applications.
* **Confidential Containers (CoCo / Kata Containers):** Container pods running inside lightweight TEEs rely on paravirtualized file and network proxies across an untrusted host. ContractGuard's small TCB (834 LoC) fits strict container footprint budgets.
* **Confidential VM Virtio Bounce Buffers:** Guest kernel drivers in AMD SEV-SNP and Intel TDX exchange descriptors and I/O buffers with an untrusted hypervisor over shared memory. Copy-once reads and interval checks directly harden that guest-host driver boundary.
* **OS Security Teaching and Reproducible Benchmarking:** Provides a self-contained, zero-cost lab testbed for studying syscall boundary attacks, memory-safety canaries, and TCB minimization on standard student laptops.

---

## Limitations

* **Hardware Emulation vs. Physical TEEs:** The current testbed models the trusted-untrusted split using two isolated Linux processes and POSIX shared memory (`shm_open`) rather than running inside physical Intel TDX, AMD SEV-SNP, or Intel SGX hardware. Absolute microsecond latencies will differ on hardware TEEs due to VM-exit or enclave-transition costs, though the relative software checking overhead and security invariants remain the same.
* **Synchronous Syscall Model:** ContractGuard currently targets synchronous request-response system calls (`open`, `read`, `write`, `close`, `mmap`, `munmap`, `clock_gettime`, `getrandom`). Asynchronous submission rings such as `io_uring` would require tracking in-flight batch descriptors.
* **Out-of-Scope Threats:** Consistent with standard Confidential Computing threat models, ContractGuard does not protect against physical hardware probing, microarchitectural side channels (cache or timing leaks), bugs inside the trusted application itself, or pure Denial-of-Service where the host refuses to schedule the workload.

---

## Citation

If you use this codebase or methodology in academic work, see [`references.bib`](references.bib) and [`manuscript/paper.tex`](manuscript/paper.tex) for the full bibliography and paper text.
