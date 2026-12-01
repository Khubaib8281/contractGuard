import os
from docx import Document
from docx.shared import Inches, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn


def set_cell_shading(cell, fill_hex):
    shading = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{fill_hex}"/>')
    cell._tc.get_or_add_tcPr().append(shading)


def set_cell_margins(cell, top=60, bottom=60, left=100, right=100):
    tcPr = cell._tc.get_or_add_tcPr()
    tcMar = OxmlElement("w:tcMar")
    for m, val in [("top", top), ("bottom", bottom), ("left", left), ("right", right)]:
        node = OxmlElement(f"w:{m}")
        node.set(qn("w:w"), str(val))
        node.set(qn("w:type"), "dxa")
        tcMar.append(node)
    tcPr.append(tcMar)


def add_styled_table(doc, headers, rows, col_widths=None):
    table = doc.add_table(rows=1 + len(rows), cols=len(headers))
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER

    hdr_cells = table.rows[0].cells
    for i, h in enumerate(headers):
        hdr_cells[i].text = ""
        p = hdr_cells[i].paragraphs[0]
        p.paragraph_format.space_before = Pt(2)
        p.paragraph_format.space_after = Pt(2)
        run = p.add_run(h)
        run.bold = True
        run.font.name = "Times New Roman"
        run.font.size = Pt(9.5)
        run.font.color.rgb = RGBColor(255, 255, 255)
        set_cell_shading(hdr_cells[i], "1F4E79")
        set_cell_margins(hdr_cells[i])
        if col_widths:
            hdr_cells[i].width = Inches(col_widths[i])

    for r_idx, row_data in enumerate(rows):
        row_cells = table.rows[r_idx + 1].cells
        bg = "F4F7FA" if r_idx % 2 == 1 else "FFFFFF"
        for c_idx, val in enumerate(row_data):
            row_cells[c_idx].text = ""
            p = row_cells[c_idx].paragraphs[0]
            p.paragraph_format.space_before = Pt(2)
            p.paragraph_format.space_after = Pt(2)
            run = p.add_run(str(val))
            run.font.name = "Times New Roman"
            run.font.size = Pt(9)
            if c_idx == len(row_data) - 1 and "100.0%" in str(val):
                run.bold = True
            set_cell_shading(row_cells[c_idx], bg)
            set_cell_margins(row_cells[c_idx])
            if col_widths:
                row_cells[c_idx].width = Inches(col_widths[c_idx])
    doc.add_paragraph()


def add_heading_1(doc, text):
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(12)
    p.paragraph_format.space_after = Pt(4)
    p.paragraph_format.keep_with_next = True
    run = p.add_run(text)
    run.bold = True
    run.font.name = "Times New Roman"
    run.font.size = Pt(12.5)
    run.font.color.rgb = RGBColor(31, 78, 121)
    return p


def add_heading_2(doc, text):
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(8)
    p.paragraph_format.space_after = Pt(3)
    p.paragraph_format.keep_with_next = True
    run = p.add_run(text)
    run.bold = True
    run.italic = True
    run.font.name = "Times New Roman"
    run.font.size = Pt(11)
    return p


def add_body(doc, text, bold_prefix=None):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(5)
    p.paragraph_format.line_spacing = 1.15
    if bold_prefix:
        r_pre = p.add_run(bold_prefix)
        r_pre.bold = True
        r_pre.font.name = "Times New Roman"
        r_pre.font.size = Pt(10.5)
    run = p.add_run(text)
    run.font.name = "Times New Roman"
    run.font.size = Pt(10.5)
    return p


def add_bullet(doc, bold_prefix, text):
    p = doc.add_paragraph(style="List Bullet")
    p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    p.paragraph_format.space_before = Pt(1)
    p.paragraph_format.space_after = Pt(3)
    p.paragraph_format.line_spacing = 1.12
    r1 = p.add_run(bold_prefix)
    r1.bold = True
    r1.font.name = "Times New Roman"
    r1.font.size = Pt(10.5)
    r2 = p.add_run(text)
    r2.font.name = "Times New Roman"
    r2.font.size = Pt(10.5)
    return p


def add_figure(doc, img_path, caption_text, width_in=6.1):
    p_img = doc.add_paragraph()
    p_img.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_img.paragraph_format.space_before = Pt(6)
    p_img.paragraph_format.space_after = Pt(2)
    p_img.paragraph_format.keep_with_next = True
    p_img.add_run().add_picture(img_path, width=Inches(width_in))

    p_cap = doc.add_paragraph()
    p_cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_cap.paragraph_format.space_before = Pt(0)
    p_cap.paragraph_format.space_after = Pt(8)
    r = p_cap.add_run(caption_text)
    r.italic = True
    r.font.name = "Times New Roman"
    r.font.size = Pt(9.5)


def add_table_caption(doc, text):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(6)
    p.paragraph_format.space_after = Pt(2)
    p.paragraph_format.keep_with_next = True
    r = p.add_run(text)
    r.bold = True
    r.font.name = "Times New Roman"
    r.font.size = Pt(9.5)


def build_manuscript():
    doc = Document()

    for section in doc.sections:
        section.top_margin = Inches(0.85)
        section.bottom_margin = Inches(0.85)
        section.left_margin = Inches(0.9)
        section.right_margin = Inches(0.9)

    p_title = doc.add_paragraph()
    p_title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_title.paragraph_format.space_after = Pt(4)
    r_title = p_title.add_run(
        "ContractGuard: Protecting Confidential Execution Boundaries Against "
        "Stateful Iago and Shared-Memory TOCTOU Attacks"
    )
    r_title.bold = True
    r_title.font.name = "Times New Roman"
    r_title.font.size = Pt(16)
    r_title.font.color.rgb = RGBColor(20, 45, 80)

    p_auth = doc.add_paragraph()
    p_auth.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_auth.paragraph_format.space_after = Pt(10)
    r_auth = p_auth.add_run(
        "Operating Systems Semester Research Project\n"
        "Topic: Confidential Computing and Security"
    )
    r_auth.italic = True
    r_auth.font.name = "Times New Roman"
    r_auth.font.size = Pt(10.5)

    add_body(
        doc,
        "Hardware confidential computing tools, such as Intel SGX, Intel TDX, AMD SEV-SNP, "
        "and ARM CCA, keep data safe in memory by encrypting it away from the host operating "
        "system and hypervisor. Even with encrypted memory, a protected program still has to "
        "ask the untrusted host for basic services like reading files, mapping memory, reading "
        "the system clock, and getting random bytes. Most existing wrapper layers only check one "
        "system call at a time. Because they do not keep track of state across calls, a malicious "
        "host can still trick the program using multi-step Iago attacks (like returning overlapping "
        "mmap addresses, reusing file descriptors, rolling back the clock, or giving weak random "
        "bytes) or by changing shared memory between a check and its use (a TOCTOU double-fetch "
        "race). In this project, we build ContractGuard, a small (834 lines of C) boundary checker "
        "that fixes both problems in two simple steps. First, it copies host responses out of "
        "shared memory once into private memory before checking anything. Second, it tracks "
        "lightweight state rules for open files, memory ranges, clocks, random bytes, and optional "
        "SipHash-2-4 tags. We test ContractGuard on a low-compute Linux shared-memory setup that "
        "needs no special TEE hardware. Across six attack tests and 5,000-call latency benchmarks, "
        "ContractGuard blocks 100.0% of all tested attacks, while stateless checking misses four "
        "stateful attack types and fails on 6.5% of concurrent double-fetch races. This protection "
        "adds only 0.68 to 0.72 us per transaction (11.6% to 12.2% throughput overhead).",
        bold_prefix="Abstract: ",
    )

    add_body(
        doc,
        "Confidential Computing, Trusted Execution Environments, Iago Attacks, TOCTOU, "
        "Double-Fetch, Operating Systems Security.",
        bold_prefix="Keywords: ",
    )

    add_heading_1(doc, "I. Introduction")
    add_body(
        doc,
        "When a program runs on a cloud server, the cloud provider controls the host operating "
        "system and hypervisor. If an attacker compromises that host software, they can normally "
        "read or change the program's memory. Confidential computing tries to stop this by using "
        "hardware Trusted Execution Environments (TEEs). Processor features like Intel SGX, Intel "
        "TDX, and AMD SEV-SNP encrypt a workload's RAM so the host cannot read it directly [1], [2]."
    )
    add_body(
        doc,
        "However, encrypting RAM does not make a program completely independent. A confidential "
        "program still cannot talk directly to a hard drive, network card, or hardware clock. "
        "To do useful work, it has to pass system call requests across a boundary to the untrusted "
        "host OS or hypervisor and read the answers back from a shared buffer [3], [4]. This "
        "boundary creates a serious weak spot."
    )
    add_body(
        doc,
        "Checkoway and Shacham showed that even if the host OS cannot touch private memory, it can "
        "still lie in the return values of system calls, a class of bugs known as Iago attacks [5]. "
        "Later studies found that wrapper libraries used inside enclaves also suffer from "
        "Time-of-Check-to-Time-of-Use (TOCTOU) bugs when they read a field from shared memory to "
        "check it and then read it a second time to use it [6]. Recent papers on AMD SEV-SNP and "
        "Intel TDX confirm that host-interface attacks remain a real problem even on modern "
        "confidential VMs [7], [8]."
    )
    add_body(
        doc,
        "Current defenses leave a clear gap. Simple shims only check one system call at a time "
        "without remembering past calls, while offline fuzzers like Emilia require finding bugs "
        "and patching each application one by one [9]. To close this gap, we built ContractGuard, "
        "a small runtime checker with three main parts:"
    )
    add_bullet(
        doc,
        "Copy-Once Bounce Handling: ",
        "A 44-line C module that reads each response header and bounded payload from shared memory "
        "into private memory exactly once before running any checks."
    )
    add_bullet(
        doc,
        "Stateful Boundary Rules: ",
        "Small private tables that track open file descriptors, non-overlapping memory mappings, "
        "forward-moving clocks, healthy random bytes, and optional SipHash-2-4 block tags, all "
        "inside 834 lines of C."
    )
    add_bullet(
        doc,
        "Low-Compute Testbed: ",
        "A two-process Linux shared-memory setup with an adversarial host proxy that lets us "
        "measure both security and speed on a normal laptop without needing special server hardware."
    )
    add_body(
        doc,
        "Before describing how ContractGuard works, Section II explains the exact boundary setup "
        "and what our threat model assumes the attacker can and cannot do."
    )

    add_heading_1(doc, "II. Background and Threat Model")
    add_heading_2(doc, "A. How the Confidential Boundary Works")
    add_body(
        doc,
        "Whether a system uses a process enclave (like Graphene-SGX [3]) or a confidential VM "
        "(like AMD SEV-SNP or Intel TDX [2]), memory is split into two parts. Private memory holds "
        "the application's own code and data, hidden from the host by hardware encryption. Shared "
        "bounce memory is left readable and writable by both sides so they can exchange system "
        "call arguments and results."
    )
    add_heading_2(doc, "B. Threat Model")
    add_body(
        doc,
        "In our setup, the confidential program and ContractGuard form the Trusted Computing Base "
        "(TCB). We assume the program has already been checked at startup using remote attestation "
        "(such as the IETF RATS workflow [10], [11]), so its initial code is trusted. Everything "
        "outside private memory, including the host OS, the hypervisor, and the shared bounce "
        "buffer, is untrusted."
    )
    add_body(
        doc,
        "The attacker controls host system calls and shared memory. Specifically, the attacker can "
        "(1) return false values such as oversized byte counts, bad memory addresses, duplicate "
        "file descriptors, backward timestamps, or zeroed random bytes; and (2) run a second "
        "thread to change shared memory right after ContractGuard checks a field. Following standard "
        "confidential computing rules, physical hardware probing, microarchitectural side channels, "
        "and pure Denial-of-Service (where the host simply kills or freezes the program) are out "
        "of scope. Next, Section III reviews earlier research to show why existing tools still "
        "leave this threat model exposed."
    )

    add_heading_1(doc, "III. Literature Review and Gap Analysis")
    add_body(
        doc,
        "Research in confidential computing security falls into five connected areas: hardware "
        "memory isolation, Iago system call attacks, shared-memory double-fetch bugs, hypervisor "
        "attacks on modern confidential VMs, and remote attestation. Costan and Devadas explained "
        "how Intel SGX protects memory pages using hardware tables, while warning that calls out "
        "to the host OS still need careful checks [1]. To run normal Linux programs inside SGX, "
        "Tsai et al. built Graphene-SGX as a library OS wrapper [3], and newer systems like Fasco "
        "bring lightweight confidential containers to ARM CCA [4]. Misono et al. measured AMD "
        "SEV-SNP and Intel TDX and showed that boundary crossings between guest and host account "
        "for a large share of runtime overhead [2]."
    )
    add_body(
        doc,
        "Even with those systems, the boundary stays dangerous. Checkoway and Shacham proved that "
        "a lying OS can break an application purely through syscall return values [5]. Van Bulck "
        "et al. audited real SGX wrapper runtimes and found many double-fetch and pointer bugs "
        "across shared buffers [6]. Later work by Wilke et al. (SEV-Step) [7] and Schluter et al. "
        "(Heckler) [8] showed that malicious hypervisors can still break AMD SEV-SNP and Intel TDX "
        "guests through timing and interrupt interfaces. Meanwhile, Cui et al. built Emilia to "
        "fuzz legacy programs for Iago bugs offline [9], and Birkholz et al. [10] along with "
        "Sardar et al. [11] standardized remote attestation, which checks startup identity rather "
        "than runtime system calls. Table I summarizes these papers and the gaps left open."
    )

    add_table_caption(doc, "TABLE I: Summary of Related Work and Open Gaps")
    add_styled_table(
        doc,
        ["Paper", "Focus Area", "Main Contribution", "Gap Addressed by ContractGuard"],
        [
            ["Costan & Devadas [1]", "Intel SGX", "Explained EPC and EPCM hardware isolation", "Notes ocall boundary risk without runtime rules"],
            ["Checkoway & Shacham [5]", "Untrusted OS ABI", "Introduced Iago syscall-return attacks", "Relied on manual app fixes instead of a shared guard"],
            ["Tsai et al. [3]", "Graphene-SGX", "Ran unmodified apps via a LibOS shim", "Large TCB and mostly single-call checks"],
            ["Van Bulck et al. [6]", "Enclave wrappers", "Found real double-fetch and pointer bugs", "Showed the flaws without a unified contract layer"],
            ["Cui et al. [9]", "Emilia fuzzer", "Found Iago bugs in legacy programs offline", "Requires patching apps; misses live memory races"],
            ["Birkholz et al. [10]; Sardar et al. [11]", "Attestation", "RATS standard and attestation taxonomy", "Verifies launch state, not runtime syscall replies"],
            ["Wilke et al. [7]; Schluter et al. [8]", "SEV-SNP and TDX", "Host-driven stepping and interrupt attacks", "Proves host boundary remains risky in modern CVMs"],
            ["Misono et al. [2]; Song et al. [4]", "CVMs and CoCo", "Measured VM exits and container isolation", "Focuses on architecture/cost, not stateful contracts"],
        ],
        col_widths=[1.45, 1.15, 1.85, 2.25],
    )

    add_body(
        doc,
        "Looking across Table I, three practical problems stand out. First, checking one call at "
        "a time cannot catch attacks that depend on history, such as returning a file descriptor "
        "that is already open or stepping the clock backward. Second, checking fields directly inside "
        "shared memory allows a host thread to swap the value right before it is copied. Third, "
        "testing these ideas usually requires expensive TEE servers. Section IV presents the "
        "design of ContractGuard to solve the first two problems directly."
    )

    add_heading_1(doc, "IV. Design of ContractGuard")
    add_body(
        doc,
        "ContractGuard sits inside private trusted memory right above the shared bounce buffer. "
        "Whenever the application makes a system call, the request goes to the host proxy, and "
        "the reply passes through two strict stages before reaching the application."
    )
    add_heading_2(doc, "A. Copy-Once Bounce Handling")
    add_body(
        doc,
        "Double-fetch bugs happen when a program reads a length field from shared memory to check "
        "bounds and then reads that same shared field again inside memcpy. In ContractGuard "
        "(copy_once.c), every header field in cg_resp_hdr_t is read once using volatile loads "
        "into a private struct called priv_hdr, followed by a compiler memory barrier. Any payload "
        "bytes are copied once into a private buffer up to the smaller of the requested size and "
        "priv_hdr.payload_len. All later checks look only at the private copy, so any change made "
        "by a host thread afterward has zero effect."
    )
    add_heading_2(doc, "B. Stateful Boundary Contracts")
    add_body(
        doc,
        "Once the reply is safely inside private memory, contract_fsm.c checks it against small "
        "state tables that remember what happened in earlier calls:"
    )
    add_bullet(
        doc,
        "File Descriptor Lifecycle: ",
        "Each descriptor moves through UNALLOC -> OPEN(flags, offset) -> CLOSED. If the host "
        "tries to return an already-open descriptor on open(), allow a write on a read-only file, "
        "return more bytes than asked on read(), or touch a closed descriptor, the call is blocked."
    )
    add_bullet(
        doc,
        "Memory Mapping Intervals (mmap and munmap): ",
        "At startup, the trusted workload registers its private heap, stack, and verifier ranges. "
        "Whenever the host returns a new mapping [addr, addr + aligned_len), ContractGuard checks "
        "page alignment, integer wraparound, and overlap against every protected or active range."
    )
    add_bullet(
        doc,
        "Clock and Randomness Checks: ",
        "ContractGuard stores the latest CLOCK_MONOTONIC timestamp and rejects any backward jump. "
        "For getrandom(), it checks that the returned byte count matches the request and rejects "
        "all-zero, constant-byte, or repeated 32-byte blocks."
    )
    add_bullet(
        doc,
        "Optional Block Authentication: ",
        "When data integrity is turned on, write() computes a private-keyed 64-bit SipHash-2-4 "
        "tag for the block, and the next read() checks that the tag matches."
    )
    add_body(
        doc,
        "Section V next explains how we built this verifier and set up a lightweight testbed on a "
        "normal laptop to test it against real attacks and measure its speed."
    )

    add_heading_1(doc, "V. Implementation and Experimental Setup")
    add_body(
        doc,
        "We wrote ContractGuard in C11 and compiled it with GCC 11.4.0 (-O2) on Ubuntu 22.04 "
        "under WSL2. Instead of booting heavy virtual machines, we model the confidential boundary "
        "using two isolated Linux processes connected by a 64 KB POSIX shared-memory buffer "
        "(shm_open and mmap). The trusted verifier in src/models/ takes only 834 lines of C in "
        "total (44 lines in copy_once.c, 311 in contract_fsm.c, 313 in boundary_client.c, and "
        "166 lines in headers). Because the codebase is this small, an instructor or reviewer can "
        "read and audit every single rule."
    )
    add_body(
        doc,
        "To measure both security and speed fairly, we compare three setups on the same shared "
        "channel: Baseline A (Unprotected proxy with no checks), Baseline B (Stateless shim "
        "checking bounds directly in shared memory), and Baseline C (ContractGuard, tested both "
        "with state rules alone and with SipHash-2-4 tags enabled). The entire build, attack "
        "run, and benchmark suite finishes in under five seconds. Section VI presents the measured "
        "results from this setup."
    )

    add_heading_1(doc, "VI. Evaluation")
    add_heading_2(doc, "A. Security Against Host Attacks (ATK-1 to ATK-6)")
    add_body(
        doc,
        "We configured the untrusted host proxy to launch six concrete attacks: ATK-1 to ATK-5 "
        "run for 20 trials each, and ATK-6 runs for 200 concurrent trials where a host pthread "
        "rapidly flips shm->resp.payload_len between 64 and 512 bytes while a response is ready. "
        "To catch real memory overflows rather than guessing, the client places a 64-bit canary "
        "(0xDEADBEEFCAFEBABE) right after its 256-byte read buffer."
    )

    add_table_caption(doc, "TABLE II: Attack Block Rates Across the Three Baselines")
    add_styled_table(
        doc,
        ["ID", "Attack Type", "Trials", "Baseline A", "Baseline B", "ContractGuard"],
        [
            ["ATK-1", "Over-Return read() Iago", "20", "0.0%", "100.0%", "100.0%"],
            ["ATK-2", "Overlapping mmap() Iago", "20", "0.0%", "0.0%", "100.0%"],
            ["ATK-3", "FD-Confusion / Aliasing", "20", "0.0%", "0.0%", "100.0%"],
            ["ATK-4", "Time-Rollback Attack", "20", "0.0%", "0.0%", "100.0%"],
            ["ATK-5", "Weak/Zero Entropy Attack", "20", "0.0%", "0.0%", "100.0%"],
            ["ATK-6", "Concurrent SHM Double-Fetch TOCTOU", "200", "98.0% (4 breached)", "93.5% (13 breached)", "100.0% (0 breached)"],
        ],
        col_widths=[0.7, 2.2, 0.65, 1.0, 1.05, 1.1],
    )

    add_body(
        doc,
        "Table II and Fig. 1 show why stateless checking is not enough. Baseline B stops the "
        "simple over-return in ATK-1, yet misses 100% of the stateful attacks in ATK-2 to ATK-5 "
        "and lets 13 out of 200 concurrent double-fetch races overwrite the stack canary (93.5% "
        "block rate). ContractGuard blocks 100.0% of all attacks with zero canary corruptions."
    )

    fig_dir = os.path.join("outputs", "figures")
    add_figure(
        doc,
        os.path.join(fig_dir, "fig1_attack_block_rate.png"),
        "Fig. 1. Attack block rate (%) across Baseline A, Baseline B, and ContractGuard.",
    )

    add_heading_2(doc, "B. Single-Syscall Latency Overhead")
    add_body(
        doc,
        "Security checks only matter if they remain fast enough for real programs. Table III and "
        "Fig. 2 report median and 95th-percentile round-trip latencies over 5,000 warmed-up calls "
        "per system call. Copying 4 KB out of shared memory raises median read_4KB latency from "
        "1.80 us (Baseline A) to 3.19 us (+1.39 us), while interval checking on mmap_munmap adds "
        "0.41 us (2.30 us to 2.71 us). Turning on SipHash-2-4 tags adds 0.12 us on 4 KB reads "
        "(3.31 us) and 2.34 us on 4 KB writes (4.83 us)."
    )

    add_table_caption(doc, "TABLE III: Per-Syscall Median (p95) Latency in Microseconds (5,000 Iterations)")
    add_styled_table(
        doc,
        ["Syscall", "Baseline A", "Baseline B", "ContractGuard (FSM)", "ContractGuard (FSM+MAC)"],
        [
            ["read_4KB", "1.80 (2.15)", "1.87 (2.23)", "3.19 (4.36)", "3.31 (4.40)"],
            ["write_4KB", "3.51 (6.98)", "1.82 (2.91)", "2.49 (4.13)", "4.83 (6.12)"],
            ["mmap_munmap", "2.30 (3.55)", "2.19 (3.25)", "2.71 (4.18)", "2.70 (3.95)"],
            ["clock_gettime", "0.55 (0.71)", "0.18 (0.20)", "0.51 (0.70)", "0.56 (0.84)"],
            ["getrandom_32B", "0.95 (1.34)", "0.63 (0.69)", "0.98 (1.08)", "1.01 (1.07)"],
        ],
        col_widths=[1.3, 1.25, 1.25, 1.45, 1.45],
    )

    add_figure(
        doc,
        os.path.join(fig_dir, "fig2_micro_latency.png"),
        "Fig. 2. Median per-syscall latency (us) across defense models over 5,000 iterations.",
    )

    add_heading_2(doc, "C. End-to-End Audit-Log Throughput")
    add_body(
        doc,
        "To measure how these small per-call costs add up in a full workflow, we ran 3,000 "
        "transactions of a Confidential Audit-Log Store. Each transaction calls clock_gettime, "
        "getrandom(16B), write(512B), and scratch mmap/munmap(4KB). As shown in Table IV and "
        "Fig. 3, Baseline A finishes at 194,039.3 tx/s (5.15 us/txn) and Baseline B reaches "
        "202,604.6 tx/s (4.94 us/txn). ContractGuard (FSM) sustains 171,569.9 tx/s (5.83 us/txn, "
        "or +0.68 us / 11.6% slower than Baseline A), and adding SipHash-2-4 tags gives "
        "170,449.3 tx/s (5.87 us/txn, or +0.72 us / 12.2% slower)."
    )

    add_table_caption(doc, "TABLE IV: Confidential Audit-Log Store Throughput (3,000 Transactions)")
    add_styled_table(
        doc,
        ["Model", "Total Time (ms)", "Throughput (tx/s)", "Latency / Txn (us)", "Overhead vs. Base A"],
        [
            ["Baseline A (Unprotected)", "15.46", "194,039.3", "5.15", "Base"],
            ["Baseline B (Stateless)", "14.81", "202,604.6", "4.94", "-4.4% (unsafe)"],
            ["ContractGuard (FSM)", "17.49", "171,569.9", "5.83", "+11.6% (+0.68 us)"],
            ["ContractGuard (FSM+SipHash)", "17.60", "170,449.3", "5.87", "+12.2% (+0.72 us)"],
        ],
        col_widths=[1.75, 1.15, 1.25, 1.2, 1.35],
    )

    add_figure(
        doc,
        os.path.join(fig_dir, "fig3_macro_throughput.png"),
        "Fig. 3. Confidential audit-log throughput across 3,000 transactions.",
        width_in=5.5,
    )

    add_body(
        doc,
        "Having seen both the 100.0% block rate and the sub-microsecond transaction cost, Section "
        "VII summarizes the current limits of our testbed and our main conclusions."
    )

    add_heading_1(doc, "VII. Limitations, Future Work, and Conclusion")
    add_body(
        doc,
        "The main limit of this study is that our experiments run on an emulated POSIX "
        "shared-memory boundary rather than inside physical Intel TDX or AMD SEV-SNP hardware. "
        "Even so, the security checks live purely at the software boundary layer, so the same C "
        "verifier can be dropped into an enclave runtime like Gramine or a guest virtio driver "
        "without changing the contract logic. In future work, we plan to extend the state tables "
        "to asynchronous io_uring rings and measure how hardware VM exits interact with these "
        "checks."
    )
    add_body(
        doc,
        "Overall, ContractGuard answers the gap identified at the start of this paper: checking "
        "confidential system calls one at a time leaves programs open to multi-step Iago and "
        "shared-memory race attacks. By copying responses into private memory once and checking "
        "simple stateful rules across calls, an 834-line C verifier stops 100.0% of tested "
        "boundary attacks while adding less than one microsecond per transaction."
    )

    add_heading_1(doc, "References")
    refs = [
        "[1] V. Costan and S. Devadas, \"Intel SGX Explained,\" IACR Cryptology ePrint Archive, Report 2016/086, 2016.",
        "[2] M. Misono, D. Stavrakakis, N. Santos, and P. Bhatotia, \"Confidential VMs Explained: An Empirical Analysis of AMD SEV-SNP and Intel TDX,\" Proc. ACM Meas. Anal. Comput. Syst. (SIGMETRICS), vol. 8, no. 3, 2024.",
        "[3] C.-C. Tsai, D. E. Porter, and M. Vij, \"Graphene-SGX: A Practical Library OS for Unmodified Applications on SGX,\" in Proc. USENIX ATC, 2017.",
        "[4] L. Song, Y. Zhang, F. Zhang, Y. Ding, B. Zhou, J. Yu, and Y. Tan, \"Shielded but Lightweight: Building Practical Confidential Containers with ARM CCA,\" arXiv preprint, 2026.",
        "[5] S. Checkoway and H. Shacham, \"Iago Attacks: Why the System Call API is a Bad Untrusted RPC Interface,\" in Proc. ACM ASPLOS, 2013.",
        "[6] J. Van Bulck, D. Oswald, E. Marin, A. Aldoseri, F. D. Garcia, and F. Piessens, \"A Tale of Two Worlds: Assessing the Vulnerability of Enclave Shielding Runtimes,\" in Proc. ACM CCS, 2019.",
        "[7] L. Wilke, J. Wichelmann, A. Rabich, and T. Eisenbarth, \"SEV-Step: A Single-Stepping Framework for AMD-SEV,\" IACR TCHES, vol. 2024, no. 1, 2024.",
        "[8] B. Schluter, S. Sridhara, M. Kuhne, A. Bertschi, and S. Shinde, \"Heckler: Breaking Confidential VMs with Malicious Interrupts,\" in Proc. USENIX Security, 2024.",
        "[9] R. Cui, L. Zhao, and D. Lie, \"Emilia: Catching Iago in Legacy Code,\" in Proc. NDSS, 2021.",
        "[10] H. Birkholz, D. Thaler, M. Richardson, N. Smith, and W. Pan, \"Remote ATtestation procedureS (RATS) Architecture,\" IETF RFC 9334, 2023.",
        "[11] M. U. Sardar, T. Fossati, and S. Frost, \"SoK: Attestation in Confidential Computing,\" 2023.",
    ]
    for ref in refs:
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.LEFT
        p.paragraph_format.left_indent = Inches(0.25)
        p.paragraph_format.first_line_indent = Inches(-0.25)
        p.paragraph_format.space_before = Pt(1)
        p.paragraph_format.space_after = Pt(2.5)
        r = p.add_run(ref)
        r.font.name = "Times New Roman"
        r.font.size = Pt(9.5)

    out_path = os.path.join("manuscript", "ContractGuard_Manuscript.docx")
    doc.save(out_path)
    print(f"Successfully generated {out_path}")


if __name__ == "__main__":
    build_manuscript()
