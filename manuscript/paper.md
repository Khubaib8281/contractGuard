# ContractGuard: Protecting Confidential Execution Boundaries Against Stateful Iago and Shared-Memory TOCTOU Attacks

> **Manuscript Mirror (Markdown Edition)** - Paired with the Word manuscript at [`ContractGuard_Manuscript.docx`](ContractGuard_Manuscript.docx), LaTeX source at [`paper.tex`](paper.tex), and BibTeX file at [`references.bib`](../references.bib).

---

## Abstract

Hardware confidential computing tools, such as Intel SGX, Intel TDX, AMD SEV-SNP, and ARM CCA, keep data safe in memory by encrypting it away from the host operating system and hypervisor. Even with encrypted memory, a protected program still has to ask the untrusted host for basic services like reading files, mapping memory, reading the system clock, and getting random bytes. Most existing wrapper layers only check one system call at a time. Because they do not keep track of state across calls, a malicious host can still trick the program using multi-step Iago attacks (like returning overlapping `mmap` addresses, reusing file descriptors, rolling back the clock, or giving weak random bytes) or by changing shared memory between a check and its use (a TOCTOU double-fetch race).

In this project, we build **ContractGuard**, a small (**834 lines of C**) boundary checker that fixes both problems in two simple steps. First, it copies host responses out of shared memory once into private memory before checking anything. Second, it tracks lightweight state rules for open files, memory ranges, clocks, random bytes, and optional SipHash-2-4 tags. We test ContractGuard on a low-compute Linux shared-memory setup that needs no special TEE hardware. Across six attack tests and 5,000-call latency benchmarks, ContractGuard blocks **100.0%** of all tested attacks, while stateless checking misses four stateful attack types and fails on 6.5% of concurrent double-fetch races. This protection adds only **0.68 to 0.72 us** per transaction (**11.6% to 12.2%** throughput overhead).

---

## I. Introduction

When a program runs on a cloud server, the cloud provider controls the host operating system and hypervisor. If an attacker compromises that host software, they can normally read or change the program's memory. Confidential computing tries to stop this by using hardware Trusted Execution Environments (TEEs). Processor features like Intel SGX, Intel TDX, and AMD SEV-SNP encrypt a workload's RAM so the host cannot read it directly.

However, encrypting RAM does not make a program completely independent. A confidential program still cannot talk directly to a hard drive, network card, or hardware clock. To do useful work, it has to pass system call requests across a boundary to the untrusted host OS or hypervisor and read the answers back from a shared buffer. This boundary creates a serious weak spot.

Checkoway and Shacham showed that even if the host OS cannot touch private memory, it can still lie in the return values of system calls, a class of bugs known as Iago attacks. Later studies found that wrapper libraries used inside enclaves also suffer from Time-of-Check-to-Time-of-Use (TOCTOU) bugs when they read a field from shared memory to check it and then read it a second time to use it. Recent papers on AMD SEV-SNP and Intel TDX confirm that host-interface attacks remain a real problem even on modern confidential VMs.

Current defenses leave a clear gap. Simple shims only check one system call at a time without remembering past calls, while offline fuzzers like Emilia require finding bugs and patching each application one by one. To close this gap, we built ContractGuard, a small runtime checker with three main parts:

* **Copy-Once Bounce Handling:** A 44-line C module that reads each response header and bounded payload from shared memory into private memory exactly once before running any checks.
* **Stateful Boundary Rules:** Small private tables that track open file descriptors, non-overlapping memory mappings, forward-moving clocks, healthy random bytes, and optional SipHash-2-4 block tags, all inside 834 lines of C.
* **Low-Compute Testbed:** A two-process Linux shared-memory setup with an adversarial host proxy that lets us measure both security and speed on a normal laptop without needing special server hardware.

Before describing how ContractGuard works, Section II explains the exact boundary setup and what our threat model assumes the attacker can and cannot do.

---

## II. Background and Threat Model

### A. How the Confidential Boundary Works

Whether a system uses a process enclave (like Graphene-SGX) or a confidential VM (like AMD SEV-SNP or Intel TDX), memory is split into two parts. Private memory holds the application's own code and data, hidden from the host by hardware encryption. Shared bounce memory is left readable and writable by both sides so they can exchange system call arguments and results.

### B. Threat Model

In our setup, the confidential program and ContractGuard form the Trusted Computing Base (TCB). We assume the program has already been checked at startup using remote attestation (such as the IETF RATS workflow), so its initial code is trusted. Everything outside private memory, including the host OS, the hypervisor, and the shared bounce buffer, is untrusted.

The attacker controls host system calls and shared memory. Specifically, the attacker can (1) return false values such as oversized byte counts, bad memory addresses, duplicate file descriptors, backward timestamps, or zeroed random bytes; and (2) run a second thread to change shared memory right after ContractGuard checks a field. Following standard confidential computing rules, physical hardware probing, microarchitectural side channels, and pure Denial-of-Service (where the host simply kills or freezes the program) are out of scope. Next, Section III reviews earlier research to show why existing tools still leave this threat model exposed.

---

## III. Literature Review and Gap Analysis

Research in confidential computing security falls into five connected areas: hardware memory isolation, Iago system call attacks, shared-memory double-fetch bugs, hypervisor attacks on modern confidential VMs, and remote attestation. Costan and Devadas explained how Intel SGX protects memory pages using hardware tables, while warning that calls out to the host OS still need careful checks. To run normal Linux programs inside SGX, Tsai et al. built Graphene-SGX as a library OS wrapper, and newer systems like Fasco bring lightweight confidential containers to ARM CCA. Misono et al. measured AMD SEV-SNP and Intel TDX and showed that boundary crossings between guest and host account for a large share of runtime overhead.

Even with those systems, the boundary stays dangerous. Checkoway and Shacham proved that a lying OS can break an application purely through syscall return values. Van Bulck et al. audited real SGX wrapper runtimes and found many double-fetch and pointer bugs across shared buffers. Later work by Wilke et al. (SEV-Step) and Schluter et al. (Heckler) showed that malicious hypervisors can still break AMD SEV-SNP and Intel TDX guests through timing and interrupt interfaces. Meanwhile, Cui et al. built Emilia to fuzz legacy programs for Iago bugs offline, and Birkholz et al. along with Sardar et al. standardized remote attestation, which checks startup identity rather than runtime system calls. Table I summarizes these papers and the gaps left open.

| Paper | Focus Area | Main Contribution | Gap Addressed by ContractGuard |
| :--- | :--- | :--- | :--- |
| Costan & Devadas (2016) | Intel SGX | Explained EPC and EPCM hardware isolation | Notes `ocall` boundary risk without runtime rules |
| Checkoway & Shacham (ASPLOS '13) | Untrusted OS ABI | Introduced Iago syscall-return attacks | Relied on manual app fixes instead of a shared guard |
| Tsai et al. (USENIX ATC '17) | Graphene-SGX | Ran unmodified apps via a LibOS shim | Large TCB and mostly single-call checks |
| Van Bulck et al. (CCS '19) | Enclave wrappers | Found real double-fetch and pointer bugs | Showed the flaws without a unified contract layer |
| Cui et al. (NDSS '21) | Emilia fuzzer | Found Iago bugs in legacy programs offline | Requires patching apps; misses live memory races |
| Birkholz et al. (RFC 9334, '23); Sardar et al. ('23) | Attestation | RATS standard and attestation taxonomy | Verifies launch state, not runtime syscall replies |
| Wilke et al. (TCHES '24); Schluter et al. (USENIX Sec '24) | SEV-SNP and TDX | Host-driven stepping and interrupt attacks | Proves host boundary remains risky in modern CVMs |
| Misono et al. (SIGMETRICS '24); Song et al. ('26) | CVMs and CoCo | Measured VM exits and container isolation | Focuses on architecture/cost, not stateful contracts |

Looking across Table I, three practical problems stand out. First, checking one call at a time cannot catch attacks that depend on history, such as returning a file descriptor that is already open or stepping the clock backward. Second, checking fields directly inside shared memory allows a host thread to swap the value right before it is copied. Third, testing these ideas usually requires expensive TEE servers. Section IV presents the design of ContractGuard to solve the first two problems directly.

---

## IV. Design of ContractGuard

ContractGuard sits inside private trusted memory right above the shared bounce buffer. Whenever the application makes a system call, the request goes to the host proxy, and the reply passes through two strict stages before reaching the application.

### A. Copy-Once Bounce Handling

Double-fetch bugs happen when a program reads a length field from shared memory to check bounds and then reads that same shared field again inside `memcpy`. In ContractGuard (`src/models/copy_once.c`), every header field in `cg_resp_hdr_t` is read once using `volatile` loads into a private struct called `priv_hdr`, followed by a compiler memory barrier. Any payload bytes are copied once into a private buffer up to the smaller of the requested size and `priv_hdr.payload_len`. All later checks look only at the private copy, so any change made by a host thread afterward has zero effect.

### B. Stateful Boundary Contracts

Once the reply is safely inside private memory, `src/models/contract_fsm.c` checks it against small state tables that remember what happened in earlier calls:

* **File Descriptor Lifecycle:** Each descriptor moves through `UNALLOC -> OPEN(flags, offset) -> CLOSED`. If the host tries to return an already-open descriptor on `open()`, allow a write on a read-only file, return more bytes than asked on `read()`, or touch a closed descriptor, the call is blocked.
* **Memory Mapping Intervals (`mmap` and `munmap`):** At startup, the trusted workload registers its private heap, stack, and verifier ranges. Whenever the host returns a new mapping `[addr, addr + aligned_len)`, ContractGuard checks page alignment, integer wraparound, and overlap against every protected or active range.
* **Clock and Randomness Checks:** ContractGuard stores the latest `CLOCK_MONOTONIC` timestamp and rejects any backward jump. For `getrandom()`, it checks that the returned byte count matches the request and rejects all-zero, constant-byte, or repeated 32-byte blocks.
* **Optional Block Authentication:** When data integrity is turned on, `write()` computes a private-keyed 64-bit SipHash-2-4 tag for the block, and the next `read()` checks that the tag matches.

Section V next explains how we built this verifier and set up a lightweight testbed on a normal laptop to test it against real attacks and measure its speed.

---

## V. Implementation and Experimental Setup

We wrote ContractGuard in C11 and compiled it with GCC 11.4.0 (`-O2`) on Ubuntu 22.04 under WSL2. Instead of booting heavy virtual machines, we model the confidential boundary using two isolated Linux processes connected by a 64 KB POSIX shared-memory buffer (`shm_open` and `mmap`). The trusted verifier in `src/models/` takes only **834 lines of C** in total (44 lines in `copy_once.c`, 311 in `contract_fsm.c`, 313 in `boundary_client.c`, and 166 lines in headers). Because the codebase is this small, an instructor or reviewer can read and audit every single rule.

To measure both security and speed fairly, we compare three setups on the same shared channel: **Baseline A** (Unprotected proxy with no checks), **Baseline B** (Stateless shim checking bounds directly in shared memory), and **Baseline C** (ContractGuard, tested both with state rules alone and with SipHash-2-4 tags enabled). The entire build, attack run, and benchmark suite finishes in under five seconds. Section VI presents the measured results from this setup.

---

## VI. Evaluation

### A. Security Against Host Attacks (ATK-1 to ATK-6)

We configured the untrusted host proxy to launch six concrete attacks: ATK-1 to ATK-5 run for 20 trials each, and ATK-6 runs for 200 concurrent trials where a host `pthread` rapidly flips `shm->resp.payload_len` between 64 and 512 bytes while a response is ready. To catch real memory overflows rather than guessing, the client places a 64-bit canary (`0xDEADBEEFCAFEBABE`) right after its 256-byte read buffer.

| ID | Attack Type | Trials | Baseline A | Baseline B | ContractGuard |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **ATK-1** | Over-Return `read()` Iago | 20 | 0.0% | 100.0% | **100.0%** |
| **ATK-2** | Overlapping `mmap()` Iago | 20 | 0.0% | 0.0% | **100.0%** |
| **ATK-3** | FD-Confusion / Aliasing | 20 | 0.0% | 0.0% | **100.0%** |
| **ATK-4** | Time-Rollback Attack | 20 | 0.0% | 0.0% | **100.0%** |
| **ATK-5** | Weak/Zero Entropy Attack | 20 | 0.0% | 0.0% | **100.0%** |
| **ATK-6** | Concurrent SHM Double-Fetch TOCTOU | 200 | 98.0% (4 breached) | 93.5% (13 breached) | **100.0% (0 breached)** |

Table II and Fig. 1 show why stateless checking is not enough. Baseline B stops the simple over-return in ATK-1, yet misses 100% of the stateful attacks in ATK-2 to ATK-5 and lets 13 out of 200 concurrent double-fetch races overwrite the stack canary (93.5% block rate). ContractGuard blocks 100.0% of all attacks with zero canary corruptions.

![Fig. 1. Attack block rate across Baseline A, Baseline B, and ContractGuard.](../outputs/figures/fig1_attack_block_rate.png)

### B. Single-Syscall Latency Overhead

Security checks only matter if they remain fast enough for real programs. Table III and Fig. 2 report median and 95th-percentile round-trip latencies over 5,000 warmed-up calls per system call. Copying 4 KB out of shared memory raises median `read_4KB` latency from 1.80 us (Baseline A) to 3.19 us (+1.39 us), while interval checking on `mmap_munmap` adds 0.41 us (2.30 us to 2.71 us). Turning on SipHash-2-4 tags adds 0.12 us on 4 KB reads (3.31 us) and 2.34 us on 4 KB writes (4.83 us).

| Syscall | Baseline A | Baseline B | ContractGuard (FSM) | ContractGuard (FSM+MAC) |
| :--- | :---: | :---: | :---: | :---: |
| `read_4KB` | 1.80 (2.15) | 1.87 (2.23) | 3.19 (4.36) | 3.31 (4.40) |
| `write_4KB` | 3.51 (6.98) | 1.82 (2.91) | 2.49 (4.13) | 4.83 (6.12) |
| `mmap_munmap` | 2.30 (3.55) | 2.19 (3.25) | 2.71 (4.18) | 2.70 (3.95) |
| `clock_gettime` | 0.55 (0.71) | 0.18 (0.20) | 0.51 (0.70) | 0.56 (0.84) |
| `getrandom_32B` | 0.95 (1.34) | 0.63 (0.69) | 0.98 (1.08) | 1.01 (1.07) |

![Fig. 2. Median per-syscall latency across defense models over 5,000 iterations.](../outputs/figures/fig2_micro_latency.png)

### C. End-to-End Audit-Log Throughput

To measure how these small per-call costs add up in a full workflow, we ran 3,000 transactions of a Confidential Audit-Log Store. Each transaction calls `clock_gettime`, `getrandom(16B)`, `write(512B)`, and scratch `mmap/munmap(4KB)`. As shown in Table IV and Fig. 3, Baseline A finishes at 194,039.3 tx/s (5.15 us/txn) and Baseline B reaches 202,604.6 tx/s (4.94 us/txn). ContractGuard (FSM) sustains **171,569.9 tx/s** (5.83 us/txn, or +0.68 us / 11.6% slower than Baseline A), and adding SipHash-2-4 tags gives **170,449.3 tx/s** (5.87 us/txn, or +0.72 us / 12.2% slower).

| Model | Total Time (ms) | Throughput (tx/s) | Latency / Txn (us) | Overhead vs. Base A |
| :--- | :---: | :---: | :---: | :---: |
| Baseline A (Unprotected) | 15.46 | 194,039.3 | 5.15 | Base |
| Baseline B (Stateless) | 14.81 | 202,604.6 | 4.94 | -4.4% (unsafe) |
| **ContractGuard (FSM)** | 17.49 | **171,569.9** | **5.83** | **+11.6% (+0.68 us)** |
| **ContractGuard (FSM+SipHash)** | 17.60 | **170,449.3** | **5.87** | **+12.2% (+0.72 us)** |

![Fig. 3. Confidential audit-log throughput across 3,000 transactions.](../outputs/figures/fig3_macro_throughput.png)

Having seen both the 100.0% block rate and the sub-microsecond transaction cost, Section VII summarizes the current limits of our testbed and our main conclusions.

---

## VII. Limitations, Future Work, and Conclusion

The main limit of this study is that our experiments run on an emulated POSIX shared-memory boundary rather than inside physical Intel TDX or AMD SEV-SNP hardware. Even so, the security checks live purely at the software boundary layer, so the same C verifier can be dropped into an enclave runtime like Gramine or a guest virtio driver without changing the contract logic. In future work, we plan to extend the state tables to asynchronous `io_uring` rings and measure how hardware VM exits interact with these checks.

Overall, ContractGuard answers the gap identified at the start of this paper: checking confidential system calls one at a time leaves programs open to multi-step Iago and shared-memory race attacks. By copying responses into private memory once and checking simple stateful rules across calls, an 834-line C verifier stops 100.0% of tested boundary attacks while adding less than one microsecond per transaction.
