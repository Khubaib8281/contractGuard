#ifndef CG_BOUNDARY_ABI_H
#define CG_BOUNDARY_ABI_H

#include <stdatomic.h>
#include <stdint.h>
#include <stddef.h>

#define CG_SHM_NAME_MAX     64
#define CG_MAX_PAYLOAD      (32 * 1024) /* 32 KB bounce payload within ~64 KB SHM */
#define CG_PATH_MAX         256

/* Syscall opcodes crossing the untrusted host-guest/enclave ABI */
typedef enum {
    CG_OP_NOP = 0,
    CG_OP_OPEN,
    CG_OP_READ,
    CG_OP_WRITE,
    CG_OP_CLOSE,
    CG_OP_MMAP,
    CG_OP_MUNMAP,
    CG_OP_CLOCK_GETTIME,
    CG_OP_GETRANDOM,
    CG_OP_SET_ATTACK,
    CG_OP_SHUTDOWN
} cg_opcode_t;

/* Adversarial host fault-injection modes */
typedef enum {
    CG_ATK_NONE = 0,
    CG_ATK_OVER_RETURN = 1,   /* ATK-1: read() returns > requested count */
    CG_ATK_MMAP_OVERLAP = 2,  /* ATK-2: mmap() returns address overlapping trusted RAM */
    CG_ATK_FD_CONFUSION = 3,  /* ATK-3: FD reuse / O_RDONLY write / closed FD */
    CG_ATK_TIME_ROLLBACK = 4, /* ATK-4: clock_gettime() rolls backward */
    CG_ATK_WEAK_ENTROPY = 5,  /* ATK-5: getrandom() returns zero/repeated bytes */
    CG_ATK_SHM_TOCTOU = 6     /* ATK-6: Concurrent host pthread mutates SHM hdr */
} cg_attack_mode_t;

/* Shared-memory channel synchronization states */
enum {
    CG_CHAN_IDLE = 0,
    CG_CHAN_REQ_READY = 1,
    CG_CHAN_RESP_READY = 2
};

typedef struct {
    uint32_t opcode;
    int32_t  fd;
    uint32_t flags;
    uint32_t mode;
    uint64_t addr_hint;
    uint64_t len;
    uint64_t trusted_probe_addr; /* Used only by adversarial injector in ATK-2 */
    uint32_t payload_len;
    char     path[CG_PATH_MAX];
} cg_req_hdr_t;

typedef struct {
    int64_t  ret_val;
    int32_t  err_no;
    uint32_t payload_len;
    uint64_t mapped_addr;
    int64_t  ts_sec;
    int64_t  ts_nsec;
} cg_resp_hdr_t;

typedef struct {
    atomic_uint state;
    cg_req_hdr_t req;
    uint8_t      req_payload[CG_MAX_PAYLOAD];
    cg_resp_hdr_t resp;
    uint8_t      resp_payload[CG_MAX_PAYLOAD];
} cg_shm_channel_t;

#endif /* CG_BOUNDARY_ABI_H */
