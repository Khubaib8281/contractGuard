#include "copy_once.h"
#include <string.h>

/*
 * Perform an explicit single-pass volatile read of each field in the
 * shared response header so the compiler cannot re-fetch from SHM later.
 */
void cg_copy_once_resp_hdr(const volatile cg_resp_hdr_t *shm_hdr,
                           cg_resp_hdr_t *priv_hdr) {
    if (!shm_hdr || !priv_hdr) return;

    priv_hdr->ret_val     = shm_hdr->ret_val;
    priv_hdr->err_no      = shm_hdr->err_no;
    priv_hdr->payload_len = shm_hdr->payload_len;
    priv_hdr->mapped_addr = shm_hdr->mapped_addr;
    priv_hdr->ts_sec      = shm_hdr->ts_sec;
    priv_hdr->ts_nsec     = shm_hdr->ts_nsec;

    /* Compiler barrier ensuring private copy completes before any validation */
    __asm__ __volatile__("" ::: "memory");
}

/*
 * Single-pass bounded payload copy into private memory.
 * Strictly clamps copy length to min(claimed_len, max_trusted_cap, CG_MAX_PAYLOAD)
 * using the ALREADY-COPIED private claimed_len (never re-reading SHM).
 */
size_t cg_copy_once_payload(const volatile uint8_t *shm_payload,
                            uint8_t *priv_buf,
                            uint32_t claimed_len,
                            size_t max_trusted_cap) {
    if (!shm_payload || !priv_buf) return 0;

    size_t n = (size_t)claimed_len;
    if (n > max_trusted_cap) n = max_trusted_cap;
    if (n > CG_MAX_PAYLOAD)  n = CG_MAX_PAYLOAD;

    for (size_t i = 0; i < n; i++) {
        priv_buf[i] = shm_payload[i];
    }

    __asm__ __volatile__("" ::: "memory");
    return n;
}
