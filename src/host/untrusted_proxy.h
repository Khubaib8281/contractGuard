#ifndef CG_UNTRUSTED_PROXY_H
#define CG_UNTRUSTED_PROXY_H

/* Runs the untrusted host proxy event loop on the named POSIX SHM channel */
int cg_run_host_proxy(const char *shm_name);

#endif /* CG_UNTRUSTED_PROXY_H */
