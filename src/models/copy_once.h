#ifndef CG_COPY_ONCE_H
#define CG_COPY_ONCE_H

#include "../common/boundary_abi.h"
#include <stddef.h>
#include <stdint.h>

/*
 * Copy-Once Bounce Marshaller (Core Novelty #1)
 *
 * Eliminates shared-memory double-fetch / TOCTOU vulnerabilities by
 * performing a single volatile copy of response metadata and bounded
 * payload bytes into private TCB memory prior to invariant checks.
 */

void cg_copy_once_resp_hdr(const volatile cg_resp_hdr_t *shm_hdr,
                           cg_resp_hdr_t *priv_hdr);

size_t cg_copy_once_payload(const volatile uint8_t *shm_payload,
                            uint8_t *priv_buf,
                            uint32_t claimed_len,
                            size_t max_trusted_cap);

#endif /* CG_COPY_ONCE_H */
