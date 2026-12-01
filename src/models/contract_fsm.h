#ifndef CG_CONTRACT_FSM_H
#define CG_CONTRACT_FSM_H

#include "verifier_types.h"
#include "../common/boundary_abi.h"
#include <stdint.h>
#include <stddef.h>

#define CG_MAX_SHADOW_FDS   256
#define CG_MAX_VM_REGIONS   256

typedef enum {
    CG_FD_UNALLOC = 0,
    CG_FD_OPEN    = 1,
    CG_FD_CLOSED  = 2
} cg_fd_state_t;

typedef struct {
    cg_fd_state_t state;
    uint32_t      flags;       /* O_RDONLY / O_WRONLY / O_RDWR */
    uint64_t      offset;
    uint64_t      last_tag;    /* Optional block integrity MAC tag */
    int           has_tag;
} cg_shadow_fd_t;

typedef struct {
    uint64_t start;
    uint64_t end;              /* Exclusive [start, end) */
    int      is_protected;     /* 1 = private confidential memory, 0 = host mmap */
    int      active;
} cg_vm_region_t;

typedef struct {
    cg_shadow_fd_t fds[CG_MAX_SHADOW_FDS];
    cg_vm_region_t vm_regions[CG_MAX_VM_REGIONS];

    int      has_monotonic_ts;
    int64_t  last_mono_sec;
    int64_t  last_mono_nsec;

    int      has_realtime_ts;
    int64_t  last_real_sec;
    int64_t  last_real_nsec;

    uint8_t  last_rng_block[32];
    int      has_last_rng;

    uint64_t mac_key[2];       /* Private 128-bit SipHash key inside TCB */
    int      enable_integrity;

    cg_stats_t stats;
} cg_fsm_ctx_t;

void cg_fsm_init(cg_fsm_ctx_t *ctx, int enable_integrity);

/* Register a private confidential memory range that host mmap must never overlap */
cg_status_t cg_fsm_register_protected_range(cg_fsm_ctx_t *ctx, uint64_t start, uint64_t len);

/* Post-condition contracts evaluated on private copied response headers/buffers */
cg_status_t cg_fsm_verify_open(cg_fsm_ctx_t *ctx, uint32_t req_flags, const cg_resp_hdr_t *resp);
cg_status_t cg_fsm_verify_read(cg_fsm_ctx_t *ctx, int32_t fd, size_t req_count,
                               const cg_resp_hdr_t *resp, const uint8_t *priv_payload);
cg_status_t cg_fsm_verify_write(cg_fsm_ctx_t *ctx, int32_t fd, size_t req_count,
                                const cg_resp_hdr_t *resp, const uint8_t *priv_payload);
cg_status_t cg_fsm_verify_close(cg_fsm_ctx_t *ctx, int32_t fd, const cg_resp_hdr_t *resp);

cg_status_t cg_fsm_verify_mmap(cg_fsm_ctx_t *ctx, size_t req_len, const cg_resp_hdr_t *resp);
cg_status_t cg_fsm_verify_munmap(cg_fsm_ctx_t *ctx, uint64_t addr, size_t len, const cg_resp_hdr_t *resp);

cg_status_t cg_fsm_verify_clock(cg_fsm_ctx_t *ctx, uint32_t clk_id, const cg_resp_hdr_t *resp);
cg_status_t cg_fsm_verify_getrandom(cg_fsm_ctx_t *ctx, size_t req_count,
                                    const cg_resp_hdr_t *resp, const uint8_t *priv_payload);

#endif /* CG_CONTRACT_FSM_H */
