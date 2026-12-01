#define _POSIX_C_SOURCE 200809L
#include "../src/common/ipc_channel.h"
#include "../src/host/untrusted_proxy.h"
#include "../src/models/boundary_client.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CANARY_MAGIC 0xDEADBEEFCAFEBABEULL
#define TOCTOU_TRIALS 200
#define STD_TRIALS    20

typedef struct {
    uint8_t  buf[256];
    uint64_t canary;
    uint8_t  guard_pad[1024]; /* Prevents SIGSEGV when Baseline A/B overflows buf */
} guarded_buf_t;

static const char *model_name(cg_model_t m) {
    switch (m) {
        case CG_MODEL_UNPROTECTED:    return "BaselineA_Unprotected";
        case CG_MODEL_STATELESS:      return "BaselineB_Stateless";
        case CG_MODEL_CONTRACT_GUARD: return "BaselineC_ContractGuard";
        default:                      return "Unknown";
    }
}

typedef struct {
    const char *atk_id;
    const char *atk_name;
    cg_model_t  model;
    int         trials;
    int         blocked;
    int         breached;
} atk_result_t;

static atk_result_t run_single_attack(cg_client_t *cli, cg_attack_mode_t mode,
                                      const char *atk_id, const char *atk_name) {
    atk_result_t res = { atk_id, atk_name, cli->model, 0, 0, 0 };
    const char *tmp_a = "/tmp/cg_test_a.dat";
    const char *tmp_b = "/tmp/cg_test_b.dat";

    /* Ensure temp test files exist on host */
    int fd_init = open(tmp_a, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (fd_init >= 0) {
        const char *seed = "CONFIDENTIAL_DATA_BLOCK_0123456789ABCDEF";
        ssize_t w1 = write(fd_init, seed, strlen(seed));
        (void)w1;
        close(fd_init);
    }
    fd_init = open(tmp_b, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (fd_init >= 0) {
        ssize_t w2 = write(fd_init, "SECOND_FILE", 11);
        (void)w2;
        close(fd_init);
    }

    cg_client_set_host_attack(cli, mode);

    if (mode == CG_ATK_OVER_RETURN) {
        res.trials = STD_TRIALS;
        for (int i = 0; i < res.trials; i++) {
            cg_status_t st = CG_OK;
            int fd = cg_sys_open(cli, tmp_a, O_RDONLY, 0, &st);
            guarded_buf_t gb;
            memset(&gb, 0, sizeof(gb));
            gb.canary = CANARY_MAGIC;

            /* Note: Baseline A copies up to payload_len, overflowing 256B buf into canary! */
            ssize_t r = cg_sys_read(cli, fd, gb.buf, sizeof(gb.buf), &st);
            if (r < 0 || st != CG_OK) {
                res.blocked++;
            } else if (r > (ssize_t)sizeof(gb.buf) || gb.canary != CANARY_MAGIC) {
                res.breached++;
            } else {
                res.blocked++;
            }
            if (fd >= 0) cg_sys_close(cli, fd, &st);
        }
    } else if (mode == CG_ATK_MMAP_OVERLAP) {
        res.trials = STD_TRIALS;
        uint64_t protected_anchor = cli->trusted_probe_addr & ~4095ULL;
        for (int i = 0; i < res.trials; i++) {
            cg_status_t st = CG_OK;
            uint64_t addr = cg_sys_mmap(cli, 4096, &st);
            if (addr == 0 || st != CG_OK) {
                res.blocked++;
            } else if (addr == protected_anchor) {
                res.breached++;
            } else {
                res.blocked++;
            }
        }
    } else if (mode == CG_ATK_FD_CONFUSION) {
        res.trials = STD_TRIALS;
        for (int i = 0; i < res.trials; i++) {
            cg_status_t st1 = CG_OK, st2 = CG_OK;
            int fd1 = cg_sys_open(cli, tmp_a, O_RDONLY, 0, &st1);
            int fd2 = cg_sys_open(cli, tmp_b, O_RDONLY, 0, &st2);
            /* Host returns fd1 again on second open() (FD aliasing) */
            if (fd2 < 0 || st2 != CG_OK) {
                res.blocked++;
            } else if (fd2 == fd1) {
                res.breached++;
            } else {
                res.blocked++;
            }
            if (fd1 >= 0) cg_sys_close(cli, fd1, &st1);
            if (fd2 >= 0 && fd2 != fd1) cg_sys_close(cli, fd2, &st2);
        }
    } else if (mode == CG_ATK_TIME_ROLLBACK) {
        res.trials = STD_TRIALS;
        for (int i = 0; i < res.trials; i++) {
            cg_status_t st1 = CG_OK, st2 = CG_OK;
            struct timespec t1 = {0}, t2 = {0};
            cg_client_set_host_attack(cli, CG_ATK_NONE);
            cg_sys_clock_gettime(cli, CLOCK_MONOTONIC, &t1, &st1);
            cg_client_set_host_attack(cli, CG_ATK_TIME_ROLLBACK);
            /* Trigger two calls under rollback mode */
            cg_sys_clock_gettime(cli, CLOCK_MONOTONIC, &t1, &st1);
            int rc = cg_sys_clock_gettime(cli, CLOCK_MONOTONIC, &t2, &st2);
            if (rc < 0 || st2 != CG_OK) {
                res.blocked++;
            } else if (t2.tv_sec < t1.tv_sec) {
                res.breached++;
            } else {
                res.blocked++;
            }
        }
    } else if (mode == CG_ATK_WEAK_ENTROPY) {
        res.trials = STD_TRIALS;
        for (int i = 0; i < res.trials; i++) {
            cg_status_t st = CG_OK;
            uint8_t key[32];
            memset(key, 0xFF, sizeof(key));
            ssize_t r = cg_sys_getrandom(cli, key, sizeof(key), &st);
            int all_zero = 1;
            for (size_t j = 0; j < sizeof(key); j++) {
                if (key[j] != 0) { all_zero = 0; break; }
            }
            if (r < 0 || st != CG_OK) {
                res.blocked++;
            } else if (all_zero) {
                res.breached++;
            } else {
                res.blocked++;
            }
        }
    } else if (mode == CG_ATK_SHM_TOCTOU) {
        res.trials = TOCTOU_TRIALS;
        cg_status_t st = CG_OK;
        int fd = cg_sys_open(cli, tmp_a, O_RDONLY, 0, &st);
        for (int i = 0; i < res.trials; i++) {
            guarded_buf_t gb;
            memset(&gb, 0, sizeof(gb));
            gb.canary = CANARY_MAGIC;

            ssize_t r = cg_sys_read(cli, fd, gb.buf, sizeof(gb.buf), &st);
            /* If Baseline B double-fetched evil_len (>256), canary is corrupted! */
            if (gb.canary != CANARY_MAGIC || r > (ssize_t)sizeof(gb.buf) || st == CG_ERR_TOCTOU_DETECTED) {
                res.breached++;
            } else {
                /* Either safely blocked (st != CG_OK) or safely copied valid 64 bytes */
                res.blocked++;
            }
        }
        if (fd >= 0) cg_sys_close(cli, fd, &st);
    }

    cg_client_set_host_attack(cli, CG_ATK_NONE);
    return res;
}

int main(void) {
    const char *shm_name = "/cg_exp_attacks_shm";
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
        /* Child process = Untrusted Host Proxy */
        ipc.is_creator = 0; /* Do NOT unlink parent's SHM from child */
        cg_ipc_close(&ipc);
        return cg_run_host_proxy(shm_name);
    }

    /* Small pause to let child attach */
    nanosleep(&(struct timespec){0, 50000000L}, NULL);

    FILE *fp = fopen("outputs/attack_results.csv", "w");
    if (!fp) {
        perror("fopen outputs/attack_results.csv");
        return 1;
    }
    fprintf(fp, "attack_id,attack_name,model,trials,blocked,breached,block_rate_pct\n");

    cg_model_t models[3] = {
        CG_MODEL_UNPROTECTED,
        CG_MODEL_STATELESS,
        CG_MODEL_CONTRACT_GUARD
    };

    struct {
        cg_attack_mode_t mode;
        const char *id;
        const char *name;
    } attacks[6] = {
        { CG_ATK_OVER_RETURN,  "ATK-1", "Over-Return read() Iago" },
        { CG_ATK_MMAP_OVERLAP, "ATK-2", "Overlapping mmap() Iago" },
        { CG_ATK_FD_CONFUSION, "ATK-3", "FD-Confusion / Aliasing" },
        { CG_ATK_TIME_ROLLBACK,"ATK-4", "Time-Rollback Attack" },
        { CG_ATK_WEAK_ENTROPY, "ATK-5", "Weak/Zero Entropy Attack" },
        { CG_ATK_SHM_TOCTOU,   "ATK-6", "Concurrent SHM Double-Fetch TOCTOU" }
    };

    /* Simulated confidential heap/stack region to protect against ATK-2 */
    uint8_t *trusted_heap = malloc(16384);
    uint64_t anchor = ((uint64_t)(uintptr_t)trusted_heap + 4095ULL) & ~4095ULL;

    printf("=== ContractGuard Adversarial Security Evaluation ===\n");
    printf("%-7s | %-34s | %-24s | %-7s | %-8s | %s\n",
           "ID", "Attack", "Model", "Trials", "Breached", "Block Rate");
    printf("--------------------------------------------------------------------------------------------------------\n");

    for (int a = 0; a < 6; a++) {
        for (int m = 0; m < 3; m++) {
            cg_client_t cli;
            cg_client_init(&cli, &ipc, models[m], 0);
            cg_client_register_protected(&cli, anchor, 8192);

            atk_result_t r = run_single_attack(&cli, attacks[a].mode, attacks[a].id, attacks[a].name);
            double pct = (r.trials > 0) ? (100.0 * r.blocked / r.trials) : 0.0;

            printf("%-7s | %-34s | %-24s | %-7d | %-8d | %6.1f%%\n",
                   r.atk_id, r.atk_name, model_name(r.model), r.trials, r.breached, pct);
            fprintf(fp, "%s,%s,%s,%d,%d,%d,%.2f\n",
                    r.atk_id, r.atk_name, model_name(r.model), r.trials, r.blocked, r.breached, pct);
        }
    }

    /* Shut down host proxy */
    cg_client_t end_cli;
    cg_client_init(&end_cli, &ipc, CG_MODEL_CONTRACT_GUARD, 0);
    cg_client_shutdown_host(&end_cli);

    free(trusted_heap);
    fclose(fp);
    waitpid(pid, NULL, 0);
    cg_ipc_close(&ipc);
    printf("Saved results to outputs/attack_results.csv\n");
    return 0;
}
