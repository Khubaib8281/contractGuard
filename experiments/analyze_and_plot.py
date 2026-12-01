import csv
import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

OUT_DIR = "outputs"
FIG_DIR = os.path.join(OUT_DIR, "figures")
os.makedirs(FIG_DIR, exist_ok=True)

plt.rcParams.update({
    "font.size": 10,
    "axes.titlesize": 11,
    "axes.labelsize": 10,
    "legend.fontsize": 9,
    "figure.dpi": 300,
})


def load_csv(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def plot_attacks(rows):
    attacks = ["ATK-1", "ATK-2", "ATK-3", "ATK-4", "ATK-5", "ATK-6"]
    models = [
        ("BaselineA_Unprotected", "Baseline A: Unprotected", "#d62728"),
        ("BaselineB_Stateless", "Baseline B: Stateless Shim", "#ff7f0e"),
        ("BaselineC_ContractGuard", "Baseline C: ContractGuard (Ours)", "#1f77b4"),
    ]
    lookup = {(r["attack_id"], r["model"]): float(r["block_rate_pct"]) for r in rows}

    x = list(range(len(attacks)))
    width = 0.25

    fig, ax = plt.subplots(figsize=(8.2, 4.0))
    for idx, (m_key, m_label, color) in enumerate(models):
        vals = [lookup.get((atk, m_key), 0.0) for atk in attacks]
        offsets = [xi + (idx - 1) * width for xi in x]
        bars = ax.bar(offsets, vals, width=width, label=m_label, color=color, edgecolor="black", linewidth=0.5)
        for b, v in zip(bars, vals):
            if v > 0:
                ax.text(b.get_x() + b.get_width() / 2, v + 2.0, f"{v:.0f}%", ha="center", va="bottom", fontsize=7.5)

    ax.set_xticks(x)
    ax.set_xticklabels([
        "ATK-1\nOver-Return",
        "ATK-2\nOverlap mmap",
        "ATK-3\nFD Aliasing",
        "ATK-4\nTime Rollback",
        "ATK-5\nWeak Entropy",
        "ATK-6\nSHM TOCTOU",
    ])
    ax.set_ylim(0, 114)
    ax.set_ylabel("Attack Block Rate (%)")
    ax.set_title("Security Effectiveness Across Adversarial Host Attacks", pad=28)
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, 1.14), ncol=3, frameon=True, fontsize=8.5)
    fig.tight_layout()
    fig.savefig(os.path.join(FIG_DIR, "fig1_attack_block_rate.png"), dpi=300)
    plt.close(fig)


def plot_micro(rows):
    syscalls = ["read_4KB", "write_4KB", "mmap_munmap", "clock_gettime", "getrandom_32B"]
    models = [
        ("BaselineA_Unprotected", "Baseline A (Unprotected)", "#7f7f7f"),
        ("BaselineB_Stateless", "Baseline B (Stateless)", "#ff7f0e"),
        ("ContractGuard_FSM", "ContractGuard (FSM)", "#1f77b4"),
        ("ContractGuard_FSM_HMAC", "ContractGuard (FSM+MAC)", "#2ca02c"),
    ]
    lookup = {(r["syscall"], r["model"]): float(r["median_us"]) for r in rows}

    x = list(range(len(syscalls)))
    width = 0.2

    fig, ax = plt.subplots(figsize=(8.6, 4.2))
    for idx, (m_key, m_label, color) in enumerate(models):
        vals = [lookup.get((sc, m_key), 0.0) for sc in syscalls]
        offsets = [xi + (idx - 1.5) * width for xi in x]
        ax.bar(offsets, vals, width=width, label=m_label, color=color, edgecolor="black", linewidth=0.5)

    ax.set_xticks(x)
    ax.set_xticklabels(["read (4KB)", "write (4KB)", "mmap+munmap", "clock_gettime", "getrandom (32B)"])
    ax.set_ylabel("Median Round-Trip Latency (us)")
    ax.set_title("Per-Syscall Boundary Latency Across Defense Models (5,000 Iters)")
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.legend(loc="upper right", frameon=True)
    fig.tight_layout()
    fig.savefig(os.path.join(FIG_DIR, "fig2_micro_latency.png"), dpi=300)
    plt.close(fig)


def plot_macro(rows):
    order = [
        ("BaselineA_Unprotected", "Baseline A\n(Unprotected)", "#7f7f7f"),
        ("BaselineB_Stateless", "Baseline B\n(Stateless)", "#ff7f0e"),
        ("ContractGuard_FSM", "ContractGuard\n(FSM Only)", "#1f77b4"),
        ("ContractGuard_FSM_HMAC", "ContractGuard\n(FSM + SipHash)", "#2ca02c"),
    ]
    lookup = {r["model"]: float(r["ops_per_sec"]) for r in rows}
    base_ops = lookup.get("BaselineA_Unprotected", 1.0)

    labels = [lbl for _, lbl, _ in order]
    vals = [lookup.get(k, 0.0) for k, _, _ in order]
    colors = [col for _, _, col in order]

    fig, ax = plt.subplots(figsize=(6.8, 4.0))
    bars = ax.bar(labels, vals, width=0.52, color=colors, edgecolor="black", linewidth=0.6)
    for b, v in zip(bars, vals):
        overhead = ((base_ops - v) / base_ops) * 100.0 if base_ops > 0 else 0.0
        tag = f"{v:,.0f} tx/s\n({overhead:+.1f}%)" if v != base_ops else f"{v:,.0f} tx/s\n(base)"
        ax.text(b.get_x() + b.get_width() / 2, v + (max(vals) * 0.02), tag, ha="center", va="bottom", fontsize=8)

    ax.set_ylim(0, max(vals) * 1.22)
    ax.set_ylabel("Throughput (Transactions / sec)")
    ax.set_title("Confidential Audit-Log Macrobenchmark Throughput (3,000 Txns)")
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    fig.tight_layout()
    fig.savefig(os.path.join(FIG_DIR, "fig3_macro_throughput.png"), dpi=300)
    plt.close(fig)


if __name__ == "__main__":
    atk_rows = load_csv(os.path.join(OUT_DIR, "attack_results.csv"))
    micro_rows = load_csv(os.path.join(OUT_DIR, "micro_latency.csv"))
    macro_rows = load_csv(os.path.join(OUT_DIR, "macro_throughput.csv"))

    plot_attacks(atk_rows)
    plot_micro(micro_rows)
    plot_macro(macro_rows)
    print("Generated 3 figures in outputs/figures/")
