/*
 * shim.h — two-phase exec with the p_ppid rewrite between fork and exec
 * (notes/swarm/B9-unsigned-exec.md §5.3; B7 implements the kernel write as
 * krw_duo_patch_proc_ppid in the app).
 */
#ifndef JBSUP_SHIM_H
#define JBSUP_SHIM_H

#include "exec.h"
#include "jbsup_protocol.h"

#include <stddef.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    pid_t pid;     /* forked child, parked before exec; -1 = none            */
    int go_w;      /* write 'g' (exec) or 'x' (cancel); -1 once released     */
    int err_r;     /* child writes int errno here when execve fails          */
    int out_r;     /* capture pipes (-1 = not captured)                       */
    int err2_r;
} shim_job;

/* Phase 1: fork and park. The child runs no code of the tool until the
 * caller has rewritten its p_ppid and called shim_release(). */
int shim_begin(char *const argv[], char *const envp[], const char *cwd, int capture, shim_job *job,
               int *errnop, char *err, size_t errsz);

/* Phase 2: let the child exec (or kill it when `cancel`), wait up to
 * `timeout_ms`, capture stdout+stderr into `capture` (owned by the caller).
 * Returns 0 when the child exited (*wait_status valid), JBSUP_E_TIMEOUT when
 * it is still running (job intact; call again to keep waiting). */
int shim_release(shim_job *job, int cancel, int timeout_ms, int *wait_status, int *timed_out, int *exec_errno,
                 int *exec_done, exec_capture *capture);

/* Closes every descriptor of a job whose child was never released. */
void shim_abandon(shim_job *job);

#ifdef __cplusplus
}
#endif
#endif /* JBSUP_SHIM_H */
