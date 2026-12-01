#ifndef CG_VERIFIER_TYPES_H
#define CG_VERIFIER_TYPES_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/* Experimental security models evaluated in the study */
typedef enum {
    CG_MODEL_UNPROTECTED = 0, /* Baseline A: No boundary checks */
    CG_MODEL_STATELESS   = 1, /* Baseline B: Per-call stateless bounds checks on SHM */
    CG_MODEL_CONTRACT_GUARD = 2 /* Baseline C: Copy-Once + Stateful FSM Contracts */
} cg_model_t;

/* Verification result codes */
typedef enum {
    CG_OK = 0,
    CG_ERR_INVALID_ARG     = -1,
    CG_ERR_BOUNDS_VIOLATION = -2,
    CG_ERR_FD_STATE        = -3,
    CG_ERR_VM_OVERLAP      = -4,
    CG_ERR_TIME_ROLLBACK   = -5,
    CG_ERR_WEAK_ENTROPY    = -6,
    CG_ERR_INTEGRITY       = -7,
    CG_ERR_TOCTOU_DETECTED = -8
} cg_status_t;

typedef struct {
    uint64_t total_calls;
    uint64_t blocked_calls;
    uint64_t integrity_checks;
} cg_stats_t;

#endif /* CG_VERIFIER_TYPES_H */
