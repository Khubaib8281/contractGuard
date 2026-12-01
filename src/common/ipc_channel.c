#define _POSIX_C_SOURCE 200809L
#include "ipc_channel.h"

#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

int cg_ipc_create(cg_ipc_t *ipc, const char *name) {
    if (!ipc || !name) return -1;
    memset(ipc, 0, sizeof(*ipc));
    snprintf(ipc->name, sizeof(ipc->name), "%s", name);
    ipc->is_creator = 1;

    shm_unlink(ipc->name);
    ipc->shm_fd = shm_open(ipc->name, O_CREAT | O_EXCL | O_RDWR, 0600);
    if (ipc->shm_fd < 0) return -1;

    if (ftruncate(ipc->shm_fd, sizeof(cg_shm_channel_t)) != 0) {
        close(ipc->shm_fd);
        shm_unlink(ipc->name);
        return -1;
    }

    void *ptr = mmap(NULL, sizeof(cg_shm_channel_t), PROT_READ | PROT_WRITE,
                     MAP_SHARED, ipc->shm_fd, 0);
    if (ptr == MAP_FAILED) {
        close(ipc->shm_fd);
        shm_unlink(ipc->name);
        return -1;
    }

    ipc->shm = (cg_shm_channel_t *)ptr;
    memset(ipc->shm, 0, sizeof(cg_shm_channel_t));
    atomic_store_explicit(&ipc->shm->state, CG_CHAN_IDLE, memory_order_release);
    return 0;
}

int cg_ipc_attach(cg_ipc_t *ipc, const char *name) {
    if (!ipc || !name) return -1;
    memset(ipc, 0, sizeof(*ipc));
    snprintf(ipc->name, sizeof(ipc->name), "%s", name);
    ipc->is_creator = 0;

    ipc->shm_fd = shm_open(ipc->name, O_RDWR, 0600);
    if (ipc->shm_fd < 0) return -1;

    void *ptr = mmap(NULL, sizeof(cg_shm_channel_t), PROT_READ | PROT_WRITE,
                     MAP_SHARED, ipc->shm_fd, 0);
    if (ptr == MAP_FAILED) {
        close(ipc->shm_fd);
        return -1;
    }

    ipc->shm = (cg_shm_channel_t *)ptr;
    return 0;
}

void cg_ipc_close(cg_ipc_t *ipc) {
    if (!ipc) return;
    if (ipc->shm && ipc->shm != MAP_FAILED) {
        munmap(ipc->shm, sizeof(cg_shm_channel_t));
        ipc->shm = NULL;
    }
    if (ipc->shm_fd >= 0) {
        close(ipc->shm_fd);
        ipc->shm_fd = -1;
    }
    if (ipc->is_creator && ipc->name[0] != '\0') {
        shm_unlink(ipc->name);
    }
}

void cg_ipc_call(cg_ipc_t *ipc) {
    atomic_store_explicit(&ipc->shm->state, CG_CHAN_REQ_READY, memory_order_release);
    uint32_t spins = 0;
    while (atomic_load_explicit(&ipc->shm->state, memory_order_acquire) != CG_CHAN_RESP_READY) {
        if (++spins > 4096) {
            sched_yield();
            spins = 0;
        }
    }
}
