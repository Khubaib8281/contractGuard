#define _POSIX_C_SOURCE 200809L
#include "boundary_client.h"
#include "copy_once.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

void cg_client_init(cg_client_t *cli, cg_ipc_t *ipc, cg_model_t model, int enable_integrity) {
    if (!cli) return;
    memset(cli, 0, sizeof(*cli));
    cli->ipc = ipc;
    cli->model = model;
    cg_fsm_init(&cli->fsm, enable_integrity);
}

cg_status_t cg_client_register_protected(cg_client_t *cli, uint64_t start, uint64_t len) {
    cli->trusted_probe_addr = start;
    return cg_fsm_register_protected_range(&cli->fsm, start, len);
}

static void prepare_req(cg_client_t *cli, cg_opcode_t op) {
    memset(&cli->ipc->shm->req, 0, sizeof(cg_req_hdr_t));
    cli->ipc->shm->req.opcode = (uint32_t)op;
    cli->ipc->shm->req.trusted_probe_addr = cli->trusted_probe_addr;
}

void cg_client_set_host_attack(cg_client_t *cli, cg_attack_mode_t mode) {
    prepare_req(cli, CG_OP_SET_ATTACK);
    cli->ipc->shm->req.flags = (uint32_t)mode;
    cg_ipc_call(cli->ipc);
    atomic_store_explicit(&cli->ipc->shm->state, CG_CHAN_IDLE, memory_order_release);
}

void cg_client_shutdown_host(cg_client_t *cli) {
    prepare_req(cli, CG_OP_SHUTDOWN);
    cg_ipc_call(cli->ipc);
    atomic_store_explicit(&cli->ipc->shm->state, CG_CHAN_IDLE, memory_order_release);
}

int cg_sys_open(cg_client_t *cli, const char *path, uint32_t flags, uint32_t mode, cg_status_t *status_out) {
    prepare_req(cli, CG_OP_OPEN);
    cli->ipc->shm->req.flags = flags;
    cli->ipc->shm->req.mode = mode;
    snprintf(cli->ipc->shm->req.path, CG_PATH_MAX, "%s", path ? path : "");
    cg_ipc_call(cli->ipc);

    cg_resp_hdr_t priv_hdr;
    if (cli->model == CG_MODEL_CONTRACT_GUARD) {
        cg_copy_once_resp_hdr(&cli->ipc->shm->resp, &priv_hdr);
        cg_status_t st = cg_fsm_verify_open(&cli->fsm, flags, &priv_hdr);
        atomic_store_explicit(&cli->ipc->shm->state, CG_CHAN_IDLE, memory_order_release);
        if (status_out) *status_out = st;
        return (st == CG_OK) ? (int)priv_hdr.ret_val : -1;
    }

    int ret = (int)cli->ipc->shm->resp.ret_val;
    if (cli->model == CG_MODEL_STATELESS && ret < -1) {
        atomic_store_explicit(&cli->ipc->shm->state, CG_CHAN_IDLE, memory_order_release);
        if (status_out) *status_out = CG_ERR_BOUNDS_VIOLATION;
        return -1;
    }
    atomic_store_explicit(&cli->ipc->shm->state, CG_CHAN_IDLE, memory_order_release);
    if (status_out) *status_out = CG_OK;
    return ret;
}

ssize_t cg_sys_read(cg_client_t *cli, int fd, void *buf, size_t count, cg_status_t *status_out) {
    if (count > CG_MAX_PAYLOAD) count = CG_MAX_PAYLOAD;
    prepare_req(cli, CG_OP_READ);
    cli->ipc->shm->req.fd = fd;
    cli->ipc->shm->req.len = (uint64_t)count;
    cg_ipc_call(cli->ipc);

    if (cli->model == CG_MODEL_CONTRACT_GUARD) {
        cg_resp_hdr_t priv_hdr;
        uint8_t priv_buf[CG_MAX_PAYLOAD];
        cg_copy_once_resp_hdr(&cli->ipc->shm->resp, &priv_hdr);

        if (priv_hdr.ret_val >= 0 && (uint64_t)priv_hdr.ret_val <= count &&
            priv_hdr.payload_len <= count) {
            cg_copy_once_payload(cli->ipc->shm->resp_payload, priv_buf,
                                 priv_hdr.payload_len, count);
        }

        cg_status_t st = cg_fsm_verify_read(&cli->fsm, fd, count, &priv_hdr, priv_buf);
        atomic_store_explicit(&cli->ipc->shm->state, CG_CHAN_IDLE, memory_order_release);
        if (st != CG_OK) {
            if (status_out) *status_out = st;
            return -1;
        }
        if (priv_hdr.ret_val > 0 && buf) {
            memcpy(buf, priv_buf, (size_t)priv_hdr.ret_val);
        }
        if (status_out) *status_out = CG_OK;
        return (ssize_t)priv_hdr.ret_val;
    }

    /*
     * Baseline B (Stateless): Reads shared memory directly at Check time,
     * then yields briefly and re-fetches payload_len at Use time (classic double-fetch).
     */
    const volatile cg_resp_hdr_t *shm_resp = &cli->ipc->shm->resp;
    if (cli->model == CG_MODEL_STATELESS) {
        int64_t check_ret = shm_resp->ret_val;
        uint32_t check_len = shm_resp->payload_len;
        if (check_ret > (int64_t)count || check_len > (uint32_t)count) {
            atomic_store_explicit(&cli->ipc->shm->state, CG_CHAN_IDLE, memory_order_release);
            if (status_out) *status_out = CG_ERR_BOUNDS_VIOLATION;
            return -1;
        }
        /* Tiny processing gap before second fetch (models real runtime check-to-use) */
        for (volatile int d = 0; d < 200; d++) {}
        uint32_t use_len = shm_resp->payload_len; /* DOUBLE-FETCH FROM SHM! */
        if (use_len > count) {
            /* Caller buffer in experiments has canary tail to safely detect overflow */
            if (buf) memcpy(buf, (const void *)cli->ipc->shm->resp_payload, use_len);
            atomic_store_explicit(&cli->ipc->shm->state, CG_CHAN_IDLE, memory_order_release);
            if (status_out) *status_out = CG_ERR_TOCTOU_DETECTED;
            return (ssize_t)use_len;
        }
        if (use_len > 0 && buf) {
            memcpy(buf, (const void *)cli->ipc->shm->resp_payload, use_len);
        }
        atomic_store_explicit(&cli->ipc->shm->state, CG_CHAN_IDLE, memory_order_release);
        if (status_out) *status_out = CG_OK;
        return (ssize_t)use_len;
    }

    /* Baseline A (Unprotected): blindly trusts host ret_val & payload_len */
    uint32_t raw_len = shm_resp->payload_len;
    int64_t raw_ret = shm_resp->ret_val;
    if (raw_len > 0 && raw_len <= CG_MAX_PAYLOAD && buf) {
        memcpy(buf, (const void *)cli->ipc->shm->resp_payload, raw_len);
    }
    atomic_store_explicit(&cli->ipc->shm->state, CG_CHAN_IDLE, memory_order_release);
    if (status_out) *status_out = CG_OK;
    return (ssize_t)raw_ret;
}

ssize_t cg_sys_write(cg_client_t *cli, int fd, const void *buf, size_t count, cg_status_t *status_out) {
    if (count > CG_MAX_PAYLOAD) count = CG_MAX_PAYLOAD;
    prepare_req(cli, CG_OP_WRITE);
    cli->ipc->shm->req.fd = fd;
    cli->ipc->shm->req.len = (uint64_t)count;
    cli->ipc->shm->req.payload_len = (uint32_t)count;
    if (count > 0 && buf) {
        memcpy(cli->ipc->shm->req_payload, buf, count);
    }
    cg_ipc_call(cli->ipc);

    if (cli->model == CG_MODEL_CONTRACT_GUARD) {
        cg_resp_hdr_t priv_hdr;
        cg_copy_once_resp_hdr(&cli->ipc->shm->resp, &priv_hdr);
        cg_status_t st = cg_fsm_verify_write(&cli->fsm, fd, count, &priv_hdr, (const uint8_t *)buf);
        atomic_store_explicit(&cli->ipc->shm->state, CG_CHAN_IDLE, memory_order_release);
        if (status_out) *status_out = st;
        return (st == CG_OK) ? (ssize_t)priv_hdr.ret_val : -1;
    }

    int64_t ret = cli->ipc->shm->resp.ret_val;
    if (cli->model == CG_MODEL_STATELESS && ret > (int64_t)count) {
        atomic_store_explicit(&cli->ipc->shm->state, CG_CHAN_IDLE, memory_order_release);
        if (status_out) *status_out = CG_ERR_BOUNDS_VIOLATION;
        return -1;
    }
    atomic_store_explicit(&cli->ipc->shm->state, CG_CHAN_IDLE, memory_order_release);
    if (status_out) *status_out = CG_OK;
    return (ssize_t)ret;
}

int cg_sys_close(cg_client_t *cli, int fd, cg_status_t *status_out) {
    prepare_req(cli, CG_OP_CLOSE);
    cli->ipc->shm->req.fd = fd;
    cg_ipc_call(cli->ipc);

    if (cli->model == CG_MODEL_CONTRACT_GUARD) {
        cg_resp_hdr_t priv_hdr;
        cg_copy_once_resp_hdr(&cli->ipc->shm->resp, &priv_hdr);
        cg_status_t st = cg_fsm_verify_close(&cli->fsm, fd, &priv_hdr);
        atomic_store_explicit(&cli->ipc->shm->state, CG_CHAN_IDLE, memory_order_release);
        if (status_out) *status_out = st;
        return (st == CG_OK) ? (int)priv_hdr.ret_val : -1;
    }

    int ret = (int)cli->ipc->shm->resp.ret_val;
    atomic_store_explicit(&cli->ipc->shm->state, CG_CHAN_IDLE, memory_order_release);
    if (status_out) *status_out = CG_OK;
    return ret;
}

uint64_t cg_sys_mmap(cg_client_t *cli, size_t len, cg_status_t *status_out) {
    prepare_req(cli, CG_OP_MMAP);
    cli->ipc->shm->req.len = (uint64_t)len;
    cg_ipc_call(cli->ipc);

    if (cli->model == CG_MODEL_CONTRACT_GUARD) {
        cg_resp_hdr_t priv_hdr;
        cg_copy_once_resp_hdr(&cli->ipc->shm->resp, &priv_hdr);
        cg_status_t st = cg_fsm_verify_mmap(&cli->fsm, len, &priv_hdr);
        atomic_store_explicit(&cli->ipc->shm->state, CG_CHAN_IDLE, memory_order_release);
        if (status_out) *status_out = st;
        return (st == CG_OK) ? priv_hdr.mapped_addr : 0;
    }

    uint64_t addr = cli->ipc->shm->resp.mapped_addr;
    int64_t ret = cli->ipc->shm->resp.ret_val;
    atomic_store_explicit(&cli->ipc->shm->state, CG_CHAN_IDLE, memory_order_release);
    if (cli->model == CG_MODEL_STATELESS && (ret < 0 || addr == 0)) {
        if (status_out) *status_out = CG_ERR_BOUNDS_VIOLATION;
        return 0;
    }
    if (status_out) *status_out = CG_OK;
    return addr;
}

int cg_sys_munmap(cg_client_t *cli, uint64_t addr, size_t len, cg_status_t *status_out) {
    prepare_req(cli, CG_OP_MUNMAP);
    cli->ipc->shm->req.addr_hint = addr;
    cli->ipc->shm->req.len = (uint64_t)len;
    cg_ipc_call(cli->ipc);

    if (cli->model == CG_MODEL_CONTRACT_GUARD) {
        cg_resp_hdr_t priv_hdr;
        cg_copy_once_resp_hdr(&cli->ipc->shm->resp, &priv_hdr);
        cg_status_t st = cg_fsm_verify_munmap(&cli->fsm, addr, len, &priv_hdr);
        atomic_store_explicit(&cli->ipc->shm->state, CG_CHAN_IDLE, memory_order_release);
        if (status_out) *status_out = st;
        return (st == CG_OK) ? (int)priv_hdr.ret_val : -1;
    }

    int ret = (int)cli->ipc->shm->resp.ret_val;
    atomic_store_explicit(&cli->ipc->shm->state, CG_CHAN_IDLE, memory_order_release);
    if (status_out) *status_out = CG_OK;
    return ret;
}

int cg_sys_clock_gettime(cg_client_t *cli, uint32_t clk_id, struct timespec *ts, cg_status_t *status_out) {
    prepare_req(cli, CG_OP_CLOCK_GETTIME);
    cli->ipc->shm->req.flags = clk_id;
    cg_ipc_call(cli->ipc);

    if (cli->model == CG_MODEL_CONTRACT_GUARD) {
        cg_resp_hdr_t priv_hdr;
        cg_copy_once_resp_hdr(&cli->ipc->shm->resp, &priv_hdr);
        cg_status_t st = cg_fsm_verify_clock(&cli->fsm, clk_id, &priv_hdr);
        atomic_store_explicit(&cli->ipc->shm->state, CG_CHAN_IDLE, memory_order_release);
        if (st == CG_OK && ts) {
            ts->tv_sec = priv_hdr.ts_sec;
            ts->tv_nsec = priv_hdr.ts_nsec;
        }
        if (status_out) *status_out = st;
        return (st == CG_OK) ? (int)priv_hdr.ret_val : -1;
    }

    int64_t ret = cli->ipc->shm->resp.ret_val;
    if (ts) {
        ts->tv_sec = cli->ipc->shm->resp.ts_sec;
        ts->tv_nsec = cli->ipc->shm->resp.ts_nsec;
    }
    atomic_store_explicit(&cli->ipc->shm->state, CG_CHAN_IDLE, memory_order_release);
    if (cli->model == CG_MODEL_STATELESS && ret < 0) {
        if (status_out) *status_out = CG_ERR_BOUNDS_VIOLATION;
        return -1;
    }
    if (status_out) *status_out = CG_OK;
    return (int)ret;
}

ssize_t cg_sys_getrandom(cg_client_t *cli, void *buf, size_t count, cg_status_t *status_out) {
    if (count > CG_MAX_PAYLOAD) count = CG_MAX_PAYLOAD;
    prepare_req(cli, CG_OP_GETRANDOM);
    cli->ipc->shm->req.len = (uint64_t)count;
    cg_ipc_call(cli->ipc);

    if (cli->model == CG_MODEL_CONTRACT_GUARD) {
        cg_resp_hdr_t priv_hdr;
        uint8_t priv_buf[CG_MAX_PAYLOAD];
        cg_copy_once_resp_hdr(&cli->ipc->shm->resp, &priv_hdr);

        if (priv_hdr.ret_val >= 0 && (uint64_t)priv_hdr.ret_val <= count &&
            priv_hdr.payload_len <= count) {
            cg_copy_once_payload(cli->ipc->shm->resp_payload, priv_buf,
                                 priv_hdr.payload_len, count);
        }

        cg_status_t st = cg_fsm_verify_getrandom(&cli->fsm, count, &priv_hdr, priv_buf);
        atomic_store_explicit(&cli->ipc->shm->state, CG_CHAN_IDLE, memory_order_release);
        if (st != CG_OK) {
            if (status_out) *status_out = st;
            return -1;
        }
        if (priv_hdr.ret_val > 0 && buf) {
            memcpy(buf, priv_buf, (size_t)priv_hdr.ret_val);
        }
        if (status_out) *status_out = CG_OK;
        return (ssize_t)priv_hdr.ret_val;
    }

    int64_t ret = cli->ipc->shm->resp.ret_val;
    uint32_t plen = cli->ipc->shm->resp.payload_len;
    if (cli->model == CG_MODEL_STATELESS && (ret != (int64_t)count || plen != count)) {
        atomic_store_explicit(&cli->ipc->shm->state, CG_CHAN_IDLE, memory_order_release);
        if (status_out) *status_out = CG_ERR_BOUNDS_VIOLATION;
        return -1;
    }
    if (plen > 0 && plen <= count && buf) {
        memcpy(buf, (const void *)cli->ipc->shm->resp_payload, plen);
    }
    atomic_store_explicit(&cli->ipc->shm->state, CG_CHAN_IDLE, memory_order_release);
    if (status_out) *status_out = CG_OK;
    return (ssize_t)ret;
}
