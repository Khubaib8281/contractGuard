#ifndef CG_IPC_CHANNEL_H
#define CG_IPC_CHANNEL_H

#include "boundary_abi.h"

typedef struct {
    char name[CG_SHM_NAME_MAX];
    int shm_fd;
    cg_shm_channel_t *shm;
    int is_creator;
} cg_ipc_t;

/* Create a new POSIX shared-memory bounce channel (called by orchestrator/trusted side) */
int cg_ipc_create(cg_ipc_t *ipc, const char *name);

/* Attach to an existing POSIX shared-memory bounce channel (called by host proxy) */
int cg_ipc_attach(cg_ipc_t *ipc, const char *name);

/* Clean up mappings and unlink shared memory if creator */
void cg_ipc_close(cg_ipc_t *ipc);

/* Submit request and wait for host response */
void cg_ipc_call(cg_ipc_t *ipc);

#endif /* CG_IPC_CHANNEL_H */
