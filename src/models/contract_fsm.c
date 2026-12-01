#include "contract_fsm.h"

#include <fcntl.h>
#include <string.h>
#include <time.h>

#define CG_PAGE_SIZE 4096ULL

/* --- Compact SipHash-2-4 (128-bit private key) for optional I/O integrity --- */
static inline uint64_t rotl64(uint64_t x, int b) {
    return (x << b) | (x >> (64 - b));
}

#define SIPROUND do { \
    v0 += v1; v1 = rotl64(v1, 13); v1 ^= v0; v0 = rotl64(v0, 32); \
    v2 += v3; v3 = rotl64(v3, 16); v3 ^= v2; \
    v0 += v3; v3 = rotl64(v3, 21); v3 ^= v0; \
    v2 += v1; v1 = rotl64(v1, 17); v1 ^= v2; v2 = rotl64(v2, 32); \
} while (0)

static uint64_t siphash24(const uint64_t key[2], const uint8_t *data, size_t len) {
    uint64_t v0 = 0x736f6d6570736575ULL ^ key[0];
    uint64_t v1 = 0x646f72616e646f6dULL ^ key[1];
    uint64_t v2 = 0x6c7967656e657261ULL ^ key[0];
    uint64_t v3 = 0x7465646279746573ULL ^ key[1];

    size_t blocks = len / 8;
    for (size_t i = 0; i < blocks; i++) {
        uint64_t m = 0;
        memcpy(&m, data + i * 8, 8);
        v3 ^= m;
        SIPROUND; SIPROUND;
        v0 ^= m;
    }

    uint64_t b = ((uint64_t)len) << 56;
    const uint8_t *tail = data + blocks * 8;
    switch (len & 7) {
        case 7: b |= ((uint64_t)tail[6]) << 48; /* fallthrough */
        case 6: b |= ((uint64_t)tail[5]) << 40; /* fallthrough */
        case 5: b |= ((uint64_t)tail[4]) << 32; /* fallthrough */
        case 4: b |= ((uint64_t)tail[3]) << 24; /* fallthrough */
        case 3: b |= ((uint64_t)tail[2]) << 16; /* fallthrough */
        case 2: b |= ((uint64_t)tail[1]) << 8;  /* fallthrough */
        case 1: b |= ((uint64_t)tail[0]); break;
        default: break;
    }

    v3 ^= b;
    SIPROUND; SIPROUND;
    v0 ^= b;
    v2 ^= 0xff;
    SIPROUND; SIPROUND; SIPROUND; SIPROUND;
    return v0 ^ v1 ^ v2 ^ v3;
}

void cg_fsm_init(cg_fsm_ctx_t *ctx, int enable_integrity) {
    if (!ctx) return;
    memset(ctx, 0, sizeof(*ctx));
    ctx->enable_integrity = enable_integrity ? 1 : 0;
    /* Fixed simulated enclave sealing key for deterministic evaluation */
    ctx->mac_key[0] = 0x0f1e2d3c4b5a6978ULL;
    ctx->mac_key[1] = 0x8796a5b4c3d2e1f0ULL;
}

cg_status_t cg_fsm_register_protected_range(cg_fsm_ctx_t *ctx, uint64_t start, uint64_t len) {
    if (!ctx || len == 0 || start + len < start) return CG_ERR_INVALID_ARG;
    for (size_t i = 0; i < CG_MAX_VM_REGIONS; i++) {
        if (!ctx->vm_regions[i].active) {
            ctx->vm_regions[i].start = start;
            ctx->vm_regions[i].end = start + len;
            ctx->vm_regions[i].is_protected = 1;
            ctx->vm_regions[i].active = 1;
            return CG_OK;
        }
    }
    return CG_ERR_INVALID_ARG;
}

/* --- 1. File Descriptor Lifecycle Contracts --- */
cg_status_t cg_fsm_verify_open(cg_fsm_ctx_t *ctx, uint32_t req_flags, const cg_resp_hdr_t *resp) {
    ctx->stats.total_calls++;
    if (resp->ret_val < 0) return CG_OK; /* Legitimate host open failure */

    int32_t fd = (int32_t)resp->ret_val;
    if (fd < 0 || fd >= CG_MAX_SHADOW_FDS) {
        ctx->stats.blocked_calls++;
        return CG_ERR_FD_STATE;
    }
    /* Prevent host FD-aliasing attack (returning an already-open FD) */
    if (ctx->fds[fd].state == CG_FD_OPEN) {
        ctx->stats.blocked_calls++;
        return CG_ERR_FD_STATE;
    }

    ctx->fds[fd].state = CG_FD_OPEN;
    ctx->fds[fd].flags = req_flags;
    ctx->fds[fd].offset = 0;
    ctx->fds[fd].has_tag = 0;
    return CG_OK;
}

cg_status_t cg_fsm_verify_read(cg_fsm_ctx_t *ctx, int32_t fd, size_t req_count,
                               const cg_resp_hdr_t *resp, const uint8_t *priv_payload) {
    ctx->stats.total_calls++;
    if (fd < 0 || fd >= CG_MAX_SHADOW_FDS) {
        ctx->stats.blocked_calls++;
        return CG_ERR_FD_STATE;
    }

    cg_shadow_fd_t *sfd = &ctx->fds[fd];
    uint32_t accmode = sfd->flags & O_ACCMODE;
    if (sfd->state != CG_FD_OPEN || (accmode != O_RDONLY && accmode != O_RDWR)) {
        ctx->stats.blocked_calls++;
        return CG_ERR_FD_STATE;
    }

    if (resp->ret_val < 0) return CG_OK; /* Negative error return is safe */

    /* Enforce Iago bounds: 0 <= ret_val <= req_count and payload_len == ret_val */
    if ((uint64_t)resp->ret_val > req_count || resp->payload_len != (uint32_t)resp->ret_val) {
        ctx->stats.blocked_calls++;
        return CG_ERR_BOUNDS_VIOLATION;
    }

    if (ctx->enable_integrity && sfd->has_tag && resp->ret_val > 0 && priv_payload) {
        ctx->stats.integrity_checks++;
        uint64_t tag = siphash24(ctx->mac_key, priv_payload, (size_t)resp->ret_val);
        if (tag != sfd->last_tag) {
            ctx->stats.blocked_calls++;
            return CG_ERR_INTEGRITY;
        }
    }

    sfd->offset += (uint64_t)resp->ret_val;
    return CG_OK;
}

cg_status_t cg_fsm_verify_write(cg_fsm_ctx_t *ctx, int32_t fd, size_t req_count,
                                const cg_resp_hdr_t *resp, const uint8_t *priv_payload) {
    ctx->stats.total_calls++;
    if (fd < 0 || fd >= CG_MAX_SHADOW_FDS) {
        ctx->stats.blocked_calls++;
        return CG_ERR_FD_STATE;
    }

    cg_shadow_fd_t *sfd = &ctx->fds[fd];
    uint32_t accmode = sfd->flags & O_ACCMODE;
    if (sfd->state != CG_FD_OPEN || (accmode != O_WRONLY && accmode != O_RDWR)) {
        ctx->stats.blocked_calls++;
        return CG_ERR_FD_STATE;
    }

    if (resp->ret_val < 0) return CG_OK;

    if ((uint64_t)resp->ret_val > req_count) {
        ctx->stats.blocked_calls++;
        return CG_ERR_BOUNDS_VIOLATION;
    }

    if (ctx->enable_integrity && resp->ret_val > 0 && priv_payload) {
        ctx->stats.integrity_checks++;
        sfd->last_tag = siphash24(ctx->mac_key, priv_payload, (size_t)resp->ret_val);
        sfd->has_tag = 1;
    }

    sfd->offset += (uint64_t)resp->ret_val;
    return CG_OK;
}

cg_status_t cg_fsm_verify_close(cg_fsm_ctx_t *ctx, int32_t fd, const cg_resp_hdr_t *resp) {
    ctx->stats.total_calls++;
    if (fd < 0 || fd >= CG_MAX_SHADOW_FDS || ctx->fds[fd].state != CG_FD_OPEN) {
        ctx->stats.blocked_calls++;
        return CG_ERR_FD_STATE;
    }
    if (resp->ret_val == 0) {
        ctx->fds[fd].state = CG_FD_CLOSED;
        ctx->fds[fd].offset = 0;
        ctx->fds[fd].has_tag = 0;
    }
    return CG_OK;
}

/* --- 2. Virtual Memory Interval Contracts (mmap / munmap) --- */
cg_status_t cg_fsm_verify_mmap(cg_fsm_ctx_t *ctx, size_t req_len, const cg_resp_hdr_t *resp) {
    ctx->stats.total_calls++;
    if (resp->ret_val < 0) return CG_OK; /* MAP_FAILED */

    uint64_t addr = resp->mapped_addr;
    if (addr == 0 || req_len == 0 || (addr % CG_PAGE_SIZE) != 0) {
        ctx->stats.blocked_calls++;
        return CG_ERR_VM_OVERLAP;
    }

    uint64_t aligned_len = (req_len + CG_PAGE_SIZE - 1) & ~(CG_PAGE_SIZE - 1);
    if (addr + aligned_len < addr) { /* Integer wraparound check */
        ctx->stats.blocked_calls++;
        return CG_ERR_VM_OVERLAP;
    }
    uint64_t end = addr + aligned_len;

    /* Interval disjointness against all protected & active VM regions */
    int free_slot = -1;
    for (size_t i = 0; i < CG_MAX_VM_REGIONS; i++) {
        if (!ctx->vm_regions[i].active) {
            if (free_slot < 0) free_slot = (int)i;
            continue;
        }
        if (addr < ctx->vm_regions[i].end && end > ctx->vm_regions[i].start) {
            ctx->stats.blocked_calls++;
            return CG_ERR_VM_OVERLAP;
        }
    }

    if (free_slot >= 0) {
        ctx->vm_regions[free_slot].start = addr;
        ctx->vm_regions[free_slot].end = end;
        ctx->vm_regions[free_slot].is_protected = 0;
        ctx->vm_regions[free_slot].active = 1;
    }
    return CG_OK;
}

cg_status_t cg_fsm_verify_munmap(cg_fsm_ctx_t *ctx, uint64_t addr, size_t len, const cg_resp_hdr_t *resp) {
    ctx->stats.total_calls++;
    if (resp->ret_val != 0) return CG_OK;
    for (size_t i = 0; i < CG_MAX_VM_REGIONS; i++) {
        if (ctx->vm_regions[i].active && !ctx->vm_regions[i].is_protected &&
            ctx->vm_regions[i].start == addr &&
            (ctx->vm_regions[i].end - ctx->vm_regions[i].start) >= len) {
            ctx->vm_regions[i].active = 0;
            return CG_OK;
        }
    }
    ctx->stats.blocked_calls++;
    return CG_ERR_VM_OVERLAP;
}

/* --- 3. Monotonic Clock & Entropy Health Contracts --- */
cg_status_t cg_fsm_verify_clock(cg_fsm_ctx_t *ctx, uint32_t clk_id, const cg_resp_hdr_t *resp) {
    ctx->stats.total_calls++;
    if (resp->ret_val < 0) return CG_OK;

    if (resp->ts_nsec < 0 || resp->ts_nsec >= 1000000000L || resp->ts_sec < 0) {
        ctx->stats.blocked_calls++;
        return CG_ERR_TIME_ROLLBACK;
    }

    if (clk_id == CLOCK_MONOTONIC) {
        if (ctx->has_monotonic_ts) {
            if (resp->ts_sec < ctx->last_mono_sec ||
                (resp->ts_sec == ctx->last_mono_sec && resp->ts_nsec < ctx->last_mono_nsec)) {
                ctx->stats.blocked_calls++;
                return CG_ERR_TIME_ROLLBACK;
            }
        }
        ctx->has_monotonic_ts = 1;
        ctx->last_mono_sec = resp->ts_sec;
        ctx->last_mono_nsec = resp->ts_nsec;
    } else {
        if (ctx->has_realtime_ts) {
            /* Allow at most 1s NTP jitter; reject multi-second rollback attacks */
            if (resp->ts_sec + 1 < ctx->last_real_sec) {
                ctx->stats.blocked_calls++;
                return CG_ERR_TIME_ROLLBACK;
            }
        }
        ctx->has_realtime_ts = 1;
        ctx->last_real_sec = resp->ts_sec;
        ctx->last_real_nsec = resp->ts_nsec;
    }
    return CG_OK;
}

cg_status_t cg_fsm_verify_getrandom(cg_fsm_ctx_t *ctx, size_t req_count,
                                    const cg_resp_hdr_t *resp, const uint8_t *priv_payload) {
    ctx->stats.total_calls++;
    if (resp->ret_val < 0) return CG_OK;

    if ((uint64_t)resp->ret_val != req_count || resp->payload_len != (uint32_t)req_count) {
        ctx->stats.blocked_calls++;
        return CG_ERR_BOUNDS_VIOLATION;
    }

    if (req_count >= 8 && priv_payload) {
        /* Check for constant/all-zero byte degeneracy */
        uint8_t first = priv_payload[0];
        int all_same = 1;
        for (size_t i = 1; i < req_count; i++) {
            if (priv_payload[i] != first) {
                all_same = 0;
                break;
            }
        }
        if (all_same) {
            ctx->stats.blocked_calls++;
            return CG_ERR_WEAK_ENTROPY;
        }

        /* Check for exact replay of previous 32-byte entropy block */
        size_t cmp_len = req_count < 32 ? req_count : 32;
        if (ctx->has_last_rng && memcmp(ctx->last_rng_block, priv_payload, cmp_len) == 0) {
            ctx->stats.blocked_calls++;
            return CG_ERR_WEAK_ENTROPY;
        }
        memcpy(ctx->last_rng_block, priv_payload, cmp_len);
        ctx->has_last_rng = 1;
    }
    return CG_OK;
}
