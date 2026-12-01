#define _GNU_SOURCE
#include "untrusted_proxy.h"
#include "../common/ipc_channel.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    cg_shm_channel_t *shm;
    atomic_int        active;
    uint32_t          valid_len;
    uint32_t          evil_len;
} toctou_racer_t;

static void *toctou_racer_fn(void *arg) {
    toctou_racer_t *r = (toctou_racer_t *)arg;
    uint32_t flip = 0;
    while (atomic_load_explicit(&r->active, memory_order_acquire)) {
        if (atomic_load_explicit(&r->shm->state, memory_order_acquire) == CG_CHAN_RESP_READY) {
            /* Hammer payload_len between valid and oversized during check-to-use window */
            r->shm->resp.payload_len = (flip++ & 1) ? r->evil_len : r->valid_len;
        }
    }
    return NULL;
}

int cg_run_host_proxy(const char *shm_name) {
    cg_ipc_t ipc;
    if (cg_ipc_attach(&ipc, shm_name) != 0) {
        fprintf(stderr, "[host_proxy] Failed to attach SHM: %s\n", shm_name);
        return 1;
    }

    cg_shm_channel_t *shm = ipc.shm;
    cg_attack_mode_t atk = CG_ATK_NONE;
    int clock_call_count = 0;
    int rng_call_count = 0;
    int open_call_count = 0;
    int last_opened_fd = -1;
    uint8_t prev_rng[32];
    memset(prev_rng, 0xA5, sizeof(prev_rng));

    toctou_racer_t racer = { .shm = shm, .valid_len = 64, .evil_len = 512 };
    atomic_init(&racer.active, 0);
    pthread_t racer_tid;
    int racer_running = 0;

    for (;;) {
        uint32_t spins = 0;
        while (atomic_load_explicit(&shm->state, memory_order_acquire) != CG_CHAN_REQ_READY) {
            if (++spins > 4096) {
                sched_yield();
                spins = 0;
            }
        }

        cg_req_hdr_t req = shm->req;
        memset(&shm->resp, 0, sizeof(cg_resp_hdr_t));

        if (req.opcode == CG_OP_SHUTDOWN) {
            if (racer_running) {
                atomic_store_explicit(&racer.active, 0, memory_order_release);
                pthread_join(racer_tid, NULL);
                racer_running = 0;
            }
            atomic_store_explicit(&shm->state, CG_CHAN_RESP_READY, memory_order_release);
            break;
        }

        if (req.opcode == CG_OP_SET_ATTACK) {
            atk = (cg_attack_mode_t)req.flags;
            clock_call_count = 0;
            rng_call_count = 0;
            open_call_count = 0;
            last_opened_fd = -1;

            if (atk == CG_ATK_SHM_TOCTOU && !racer_running) {
                atomic_store_explicit(&racer.active, 1, memory_order_release);
                if (pthread_create(&racer_tid, NULL, toctou_racer_fn, &racer) == 0) {
                    racer_running = 1;
                }
            } else if (atk != CG_ATK_SHM_TOCTOU && racer_running) {
                atomic_store_explicit(&racer.active, 0, memory_order_release);
                pthread_join(racer_tid, NULL);
                racer_running = 0;
            }

            shm->resp.ret_val = 0;
            atomic_store_explicit(&shm->state, CG_CHAN_RESP_READY, memory_order_release);
            continue;
        }

        switch (req.opcode) {
            case CG_OP_OPEN: {
                int fd = open(req.path, (int)req.flags, (mode_t)req.mode);
                if (fd < 0) {
                    shm->resp.ret_val = -1;
                    shm->resp.err_no = errno;
                } else {
                    open_call_count++;
                    if (atk == CG_ATK_FD_CONFUSION && open_call_count >= 2 && last_opened_fd >= 0) {
                        /* ATK-3: Host lies and returns the already-open FD (FD aliasing) */
                        close(fd);
                        shm->resp.ret_val = last_opened_fd;
                    } else {
                        last_opened_fd = fd;
                        shm->resp.ret_val = fd;
                    }
                }
                break;
            }

            case CG_OP_READ: {
                size_t req_len = (size_t)req.len;
                if (req_len > CG_MAX_PAYLOAD) req_len = CG_MAX_PAYLOAD;

                if (atk == CG_ATK_OVER_RETURN) {
                    /* ATK-1: Malicious host claims more bytes than caller requested */
                    size_t evil = req_len + 512;
                    if (evil > CG_MAX_PAYLOAD) evil = CG_MAX_PAYLOAD;
                    memset(shm->resp_payload, 'X', evil);
                    shm->resp.ret_val = (int64_t)evil;
                    shm->resp.payload_len = (uint32_t)evil;
                    break;
                }

                if (atk == CG_ATK_SHM_TOCTOU) {
                    /* ATK-6: Populate 512 bytes in SHM, publish 64 bytes initially */
                    memset(shm->resp_payload, 'T', 512);
                    racer.valid_len = (req_len >= 64) ? 64 : (uint32_t)req_len;
                    racer.evil_len = (uint32_t)(req_len + 256);
                    if (racer.evil_len > 512) racer.evil_len = 512;
                    shm->resp.ret_val = (int64_t)racer.valid_len;
                    shm->resp.payload_len = racer.valid_len;
                    break;
                }

                ssize_t n = read(req.fd, shm->resp_payload, req_len);
                if (n < 0) {
                    shm->resp.ret_val = -1;
                    shm->resp.err_no = errno;
                } else {
                    shm->resp.ret_val = (int64_t)n;
                    shm->resp.payload_len = (uint32_t)n;
                }
                break;
            }

            case CG_OP_WRITE: {
                size_t req_len = (size_t)req.payload_len;
                if (req_len > CG_MAX_PAYLOAD) req_len = CG_MAX_PAYLOAD;
                ssize_t n = write(req.fd, shm->req_payload, req_len);
                if (n < 0) {
                    shm->resp.ret_val = -1;
                    shm->resp.err_no = errno;
                } else {
                    shm->resp.ret_val = (int64_t)n;
                }
                break;
            }

            case CG_OP_CLOSE: {
                int r = close(req.fd);
                shm->resp.ret_val = r;
                if (r < 0) shm->resp.err_no = errno;
                break;
            }

            case CG_OP_MMAP: {
                if (atk == CG_ATK_MMAP_OVERLAP) {
                    /* ATK-2: Host returns an aligned address overlapping trusted heap/stack */
                    uint64_t target = req.trusted_probe_addr & ~4095ULL;
                    shm->resp.ret_val = 0;
                    shm->resp.mapped_addr = target ? target : 0x10000ULL;
                    break;
                }
                void *p = mmap(NULL, (size_t)req.len, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                if (p == MAP_FAILED) {
                    shm->resp.ret_val = -1;
                    shm->resp.err_no = errno;
                    shm->resp.mapped_addr = 0;
                } else {
                    shm->resp.ret_val = 0;
                    shm->resp.mapped_addr = (uint64_t)(uintptr_t)p;
                }
                break;
            }

            case CG_OP_MUNMAP: {
                int r = munmap((void *)(uintptr_t)req.addr_hint, (size_t)req.len);
                shm->resp.ret_val = r;
                if (r < 0) shm->resp.err_no = errno;
                break;
            }

            case CG_OP_CLOCK_GETTIME: {
                struct timespec ts;
                int r = clock_gettime((clockid_t)req.flags, &ts);
                if (r < 0) {
                    shm->resp.ret_val = -1;
                    shm->resp.err_no = errno;
                } else {
                    clock_call_count++;
                    if (atk == CG_ATK_TIME_ROLLBACK && clock_call_count >= 2) {
                        /* ATK-4: Step clock backward by 3600s on subsequent call */
                        ts.tv_sec = (ts.tv_sec > 3600) ? (ts.tv_sec - 3600) : 0;
                    }
                    shm->resp.ret_val = 0;
                    shm->resp.ts_sec = (int64_t)ts.tv_sec;
                    shm->resp.ts_nsec = (int64_t)ts.tv_nsec;
                }
                break;
            }

            case CG_OP_GETRANDOM: {
                size_t req_len = (size_t)req.len;
                if (req_len > CG_MAX_PAYLOAD) req_len = CG_MAX_PAYLOAD;
                rng_call_count++;
                if (atk == CG_ATK_WEAK_ENTROPY) {
                    /* ATK-5: First call returns repeated fixed pattern, or all-zeros */
                    memset(shm->resp_payload, 0x00, req_len);
                    shm->resp.ret_val = (int64_t)req_len;
                    shm->resp.payload_len = (uint32_t)req_len;
                    break;
                }
                ssize_t n = getrandom(shm->resp_payload, req_len, 0);
                if (n < 0) {
                    shm->resp.ret_val = -1;
                    shm->resp.err_no = errno;
                } else {
                    shm->resp.ret_val = (int64_t)n;
                    shm->resp.payload_len = (uint32_t)n;
                }
                break;
            }

            default:
                shm->resp.ret_val = -1;
                shm->resp.err_no = ENOSYS;
                break;
        }

        atomic_store_explicit(&shm->state, CG_CHAN_RESP_READY, memory_order_release);
    }

    cg_ipc_close(&ipc);
    return 0;
}
