#ifndef CG_BOUNDARY_CLIENT_H
#define CG_BOUNDARY_CLIENT_H

#include "../common/ipc_channel.h"
#include "contract_fsm.h"
#include "verifier_types.h"
#include <sys/types.h>
#include <time.h>

typedef struct {
    cg_ipc_t     *ipc;
    cg_model_t    model;
    cg_fsm_ctx_t  fsm;
    uint64_t      trusted_probe_addr; /* Registered private heap/stack anchor */
} cg_client_t;

void cg_client_init(cg_client_t *cli, cg_ipc_t *ipc, cg_model_t model, int enable_integrity);
cg_status_t cg_client_register_protected(cg_client_t *cli, uint64_t start, uint64_t len);

/* Control messages to configure the host fault injector for experiments */
void cg_client_set_host_attack(cg_client_t *cli, cg_attack_mode_t mode);
void cg_client_shutdown_host(cg_client_t *cli);

/* Confidential boundary-protected syscall wrappers */
int cg_sys_open(cg_client_t *cli, const char *path, uint32_t flags, uint32_t mode, cg_status_t *status_out);
ssize_t cg_sys_read(cg_client_t *cli, int fd, void *buf, size_t count, cg_status_t *status_out);
ssize_t cg_sys_write(cg_client_t *cli, int fd, const void *buf, size_t count, cg_status_t *status_out);
int cg_sys_close(cg_client_t *cli, int fd, cg_status_t *status_out);
uint64_t cg_sys_mmap(cg_client_t *cli, size_t len, cg_status_t *status_out);
int cg_sys_munmap(cg_client_t *cli, uint64_t addr, size_t len, cg_status_t *status_out);
int cg_sys_clock_gettime(cg_client_t *cli, uint32_t clk_id, struct timespec *ts, cg_status_t *status_out);
ssize_t cg_sys_getrandom(cg_client_t *cli, void *buf, size_t count, cg_status_t *status_out);

#endif /* CG_BOUNDARY_CLIENT_H */
