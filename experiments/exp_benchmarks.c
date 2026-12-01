#define _POSIX_C_SOURCE 200809L
#include "../src/common/ipc_channel.h"
#include "../src/host/untrusted_proxy.h"
#include "../src/models/boundary_client.h"

#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MICRO_ITERS 5000
#define MACRO_TXNS  3000

static inline double now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec / 1e3;
}

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a;
    double db = *(const double *)b;
    return (da > db) - (da < db);
}

typedef struct {
    double mean;
    double median;
    double p95;
    double p99;
    double stddev;
} stats_summary_t;

static stats_summary_t compute_stats(double *samples, int n) {
    stats_summary_t s = {0};
    if (n <= 0) return s;
    double sum = 0.0;
    for (int i = 0; i < n; i++) sum += samples[i];
    s.mean = sum / n;

    double var = 0.0;
    for (int i = 0; i < n; i++) {
        double d = samples[i] - s.mean;
        var += d * d;
    }
    s.stddev = sqrt(var / n);

    qsort(samples, (size_t)n, sizeof(double), cmp_double);
    s.median = samples[n / 2];
    s.p95    = samples[(int)(0.95 * (n - 1))];
    s.p99    = samples[(int)(0.99 * (n - 1))];
    return s;
}

typedef struct {
    const char *label;
    cg_model_t  model;
    int         integrity;
} bench_cfg_t;

int main(void) {
    const char *shm_name = "/cg_exp_bench_shm";
    cg_ipc_t ipc;
    if (cg_ipc_create(&ipc, shm_name) != 0) {
        perror("cg_ipc_create");
        return 1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        cg_ipc_close(&ipc);
        return 1;
    }
    if (pid == 0) {
        ipc.is_creator = 0; /* Do NOT unlink parent's SHM from child */
        cg_ipc_close(&ipc);
        return cg_run_host_proxy(shm_name);
    }

    nanosleep(&(struct timespec){0, 50000000L}, NULL);

    const char *bench_file = "/tmp/cg_bench_io.dat";
    int init_fd = open(bench_file, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (init_fd >= 0) {
        uint8_t data[4096];
        memset(data, 0x5A, sizeof(data));
        ssize_t w0 = write(init_fd, data, sizeof(data));
        (void)w0;
        close(init_fd);
    }

    bench_cfg_t cfgs[4] = {
        { "BaselineA_Unprotected",    CG_MODEL_UNPROTECTED,    0 },
        { "BaselineB_Stateless",      CG_MODEL_STATELESS,      0 },
        { "ContractGuard_FSM",        CG_MODEL_CONTRACT_GUARD, 0 },
        { "ContractGuard_FSM_HMAC",   CG_MODEL_CONTRACT_GUARD, 1 }
    };

    FILE *f_micro = fopen("outputs/micro_latency.csv", "w");
    FILE *f_macro = fopen("outputs/macro_throughput.csv", "w");
    if (!f_micro || !f_macro) {
        perror("fopen output csv");
        return 1;
    }
    fprintf(f_micro, "model,syscall,iters,mean_us,median_us,p95_us,p99_us,stddev_us\n");
    fprintf(f_macro, "model,txns,total_ms,ops_per_sec,latency_per_txn_us\n");

    double *samples = malloc(sizeof(double) * MICRO_ITERS);
    uint8_t *io_buf = malloc(4096);
    memset(io_buf, 0x3C, 4096);

    uint8_t *trusted_heap = malloc(16384);
    uint64_t anchor = ((uint64_t)(uintptr_t)trusted_heap + 4095ULL) & ~4095ULL;

    printf("\n=== ContractGuard Microbenchmarks (%d iterations/op) ===\n", MICRO_ITERS);
    printf("%-24s | %-15s | %-9s | %-9s | %-9s\n",
           "Model", "Syscall", "Median", "p95", "p99 (us)");
    printf("----------------------------------------------------------------------------\n");

    /* Warmup IPC channel & CPU frequency scaling before timing */
    {
        cg_client_t wcli;
        cg_client_init(&wcli, &ipc, CG_MODEL_UNPROTECTED, 0);
        cg_client_set_host_attack(&wcli, CG_ATK_NONE);
        struct timespec wts;
        cg_status_t wst;
        for (int w = 0; w < 2000; w++) {
            cg_sys_clock_gettime(&wcli, CLOCK_MONOTONIC, &wts, &wst);
        }
    }

    for (int c = 0; c < 4; c++) {
        cg_client_t cli;
        cg_client_init(&cli, &ipc, cfgs[c].model, cfgs[c].integrity);
        cg_client_register_protected(&cli, anchor, 8192);
        cg_client_set_host_attack(&cli, CG_ATK_NONE);

        cg_status_t st = CG_OK;

        /* 1. read(4KB) */
        int fd = cg_sys_open(&cli, bench_file, O_RDWR, 0, &st);
        /* Seed integrity tag via write if integrity mode is enabled */
        cg_sys_write(&cli, fd, io_buf, 4096, &st);
        cg_sys_close(&cli, fd, &st);

        for (int i = 0; i < MICRO_ITERS; i++) {
            fd = cg_sys_open(&cli, bench_file, O_RDONLY, 0, &st);
            double t0 = now_us();
            cg_sys_read(&cli, fd, io_buf, 4096, &st);
            double t1 = now_us();
            samples[i] = t1 - t0;
            cg_sys_close(&cli, fd, &st);
        }
        stats_summary_t s_read = compute_stats(samples, MICRO_ITERS);
        printf("%-24s | %-15s | %9.2f | %9.2f | %9.2f\n",
               cfgs[c].label, "read_4KB", s_read.median, s_read.p95, s_read.p99);
        fprintf(f_micro, "%s,read_4KB,%d,%.3f,%.3f,%.3f,%.3f,%.3f\n",
                cfgs[c].label, MICRO_ITERS, s_read.mean, s_read.median, s_read.p95, s_read.p99, s_read.stddev);

        /* 2. write(4KB) */
        fd = cg_sys_open(&cli, bench_file, O_WRONLY, 0, &st);
        for (int i = 0; i < MICRO_ITERS; i++) {
            double t0 = now_us();
            cg_sys_write(&cli, fd, io_buf, 4096, &st);
            double t1 = now_us();
            samples[i] = t1 - t0;
        }
        cg_sys_close(&cli, fd, &st);
        stats_summary_t s_write = compute_stats(samples, MICRO_ITERS);
        printf("%-24s | %-15s | %9.2f | %9.2f | %9.2f\n",
               cfgs[c].label, "write_4KB", s_write.median, s_write.p95, s_write.p99);
        fprintf(f_micro, "%s,write_4KB,%d,%.3f,%.3f,%.3f,%.3f,%.3f\n",
                cfgs[c].label, MICRO_ITERS, s_write.mean, s_write.median, s_write.p95, s_write.p99, s_write.stddev);

        /* 3. mmap+munmap(4KB) */
        for (int i = 0; i < MICRO_ITERS; i++) {
            double t0 = now_us();
            uint64_t addr = cg_sys_mmap(&cli, 4096, &st);
            cg_sys_munmap(&cli, addr, 4096, &st);
            double t1 = now_us();
            samples[i] = t1 - t0;
        }
        stats_summary_t s_mmap = compute_stats(samples, MICRO_ITERS);
        printf("%-24s | %-15s | %9.2f | %9.2f | %9.2f\n",
               cfgs[c].label, "mmap_munmap", s_mmap.median, s_mmap.p95, s_mmap.p99);
        fprintf(f_micro, "%s,mmap_munmap,%d,%.3f,%.3f,%.3f,%.3f,%.3f\n",
                cfgs[c].label, MICRO_ITERS, s_mmap.mean, s_mmap.median, s_mmap.p95, s_mmap.p99, s_mmap.stddev);

        /* 4. clock_gettime */
        struct timespec ts;
        for (int i = 0; i < MICRO_ITERS; i++) {
            double t0 = now_us();
            cg_sys_clock_gettime(&cli, CLOCK_MONOTONIC, &ts, &st);
            double t1 = now_us();
            samples[i] = t1 - t0;
        }
        stats_summary_t s_clk = compute_stats(samples, MICRO_ITERS);
        printf("%-24s | %-15s | %9.2f | %9.2f | %9.2f\n",
               cfgs[c].label, "clock_gettime", s_clk.median, s_clk.p95, s_clk.p99);
        fprintf(f_micro, "%s,clock_gettime,%d,%.3f,%.3f,%.3f,%.3f,%.3f\n",
                cfgs[c].label, MICRO_ITERS, s_clk.mean, s_clk.median, s_clk.p95, s_clk.p99, s_clk.stddev);

        /* 5. getrandom(32B) */
        uint8_t rng[32];
        for (int i = 0; i < MICRO_ITERS; i++) {
            double t0 = now_us();
            cg_sys_getrandom(&cli, rng, sizeof(rng), &st);
            double t1 = now_us();
            samples[i] = t1 - t0;
        }
        stats_summary_t s_rng = compute_stats(samples, MICRO_ITERS);
        printf("%-24s | %-15s | %9.2f | %9.2f | %9.2f\n",
               cfgs[c].label, "getrandom_32B", s_rng.median, s_rng.p95, s_rng.p99);
        fprintf(f_micro, "%s,getrandom_32B,%d,%.3f,%.3f,%.3f,%.3f,%.3f\n",
                cfgs[c].label, MICRO_ITERS, s_rng.mean, s_rng.median, s_rng.p95, s_rng.p99, s_rng.stddev);
    }

    printf("\n=== Macrobenchmark: Confidential Audit-Log Store (%d Transactions) ===\n", MACRO_TXNS);
    printf("%-24s | %-10s | %-12s | %-12s\n", "Model", "Total (ms)", "Throughput", "us / txn");
    printf("--------------------------------------------------------------------\n");

    const char *log_file = "/tmp/cg_macro_audit.log";
    for (int c = 0; c < 4; c++) {
        cg_client_t cli;
        cg_client_init(&cli, &ipc, cfgs[c].model, cfgs[c].integrity);
        cg_client_register_protected(&cli, anchor, 8192);
        cg_client_set_host_attack(&cli, CG_ATK_NONE);

        cg_status_t st = CG_OK;
        int wfd = cg_sys_open(&cli, log_file, O_CREAT | O_WRONLY | O_TRUNC, 0600, &st);

        /* Warmup 200 transactions */
        for (int w = 0; w < 200; w++) {
            struct timespec ts;
            uint8_t nonce[16];
            uint8_t rec[512];
            cg_sys_clock_gettime(&cli, CLOCK_MONOTONIC, &ts, &st);
            cg_sys_getrandom(&cli, nonce, sizeof(nonce), &st);
            memset(rec, 0xAB, sizeof(rec));
            cg_sys_write(&cli, wfd, rec, sizeof(rec), &st);
        }

        double t0 = now_us();
        for (int t = 0; t < MACRO_TXNS; t++) {
            struct timespec ts;
            uint8_t nonce[16];
            uint8_t rec[512];
            cg_sys_clock_gettime(&cli, CLOCK_MONOTONIC, &ts, &st);
            cg_sys_getrandom(&cli, nonce, sizeof(nonce), &st);
            memcpy(rec, &ts.tv_sec, sizeof(ts.tv_sec));
            memcpy(rec + 8, nonce, sizeof(nonce));
            memset(rec + 24, (uint8_t)(t & 0xFF), sizeof(rec) - 24);
            cg_sys_write(&cli, wfd, rec, sizeof(rec), &st);
            uint64_t scratch = cg_sys_mmap(&cli, 4096, &st);
            cg_sys_munmap(&cli, scratch, 4096, &st);
        }
        double t1 = now_us();
        cg_sys_close(&cli, wfd, &st);
        double total_ms = (t1 - t0) / 1000.0;
        double ops_sec = (double)MACRO_TXNS / ((t1 - t0) / 1e6);
        double us_per_txn = (t1 - t0) / (double)MACRO_TXNS;

        printf("%-24s | %10.2f | %9.1f/s | %10.2f\n",
               cfgs[c].label, total_ms, ops_sec, us_per_txn);
        fprintf(f_macro, "%s,%d,%.3f,%.2f,%.3f\n",
                cfgs[c].label, MACRO_TXNS, total_ms, ops_sec, us_per_txn);
    }

    cg_client_t end_cli;
    cg_client_init(&end_cli, &ipc, CG_MODEL_CONTRACT_GUARD, 0);
    cg_client_shutdown_host(&end_cli);

    free(samples);
    free(io_buf);
    free(trusted_heap);
    fclose(f_micro);
    fclose(f_macro);
    waitpid(pid, NULL, 0);
    cg_ipc_close(&ipc);

    printf("Saved micro/macro results to outputs/micro_latency.csv and outputs/macro_throughput.csv\n");
    return 0;
}
