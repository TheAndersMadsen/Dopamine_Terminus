#ifndef JBSUP_EXEC_H
#define JBSUP_EXEC_H

#include "jbsup_protocol.h"

#include <stddef.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ROUTE_DIRECT 1 /* plain child of the supervisor: works only after blessing */
#define ROUTE_ORPHAN 2 /* fork M, M forks J and exits, J execs once reparented (p_ppid -> 1) */
#define ROUTE_SELF   3 /* no fork: the supervisor execve's the tool in place and is gone */

typedef struct {
    int in_fd, out_fd, err_fd; /* -1 = /dev/null; the fds are closed in the parent by exec_tool */
    const char *cwd;           /* NULL = inherit */
} exec_io;

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap; /* shim.c: allocated size while streaming */
} exec_capture;

/* The jailbreak environment every package tool gets when the caller passes none. */
char *const *exec_default_env(void);

/* Runs argv[0] through `route`. On success returns 0 and sets *pid (and
 * *slot for ROUTE_ORPHAN). *errfd receives a readable descriptor (or -1)
 * that carries an int errno if the child could not exec. Every fd in `io`
 * is closed before returning, whatever the outcome. */
int exec_tool(char *const argv[], char *const envp[], const exec_io *io, int route,
              pid_t *pid, int *slot, int *errfd, int *errnop, char *err, size_t errsz);

/* Waits for a direct child (waitpid) or a watched orphan. 0 = exited
 * (*status is a wait(2) status when *known), -1 = timeout, -2 = error. */
int exec_wait(int route, pid_t pid, int slot, int timeout_ms, int *status, int *known);

/* Reads `fd` until EOF or timeout (cap 1 MiB), then closes it. 0 = EOF seen, -1 = timeout. */
int exec_drain(int fd, exec_capture *out, int timeout_ms);
void exec_capture_free(exec_capture *c);

#ifdef __cplusplus
}
#endif
#endif /* JBSUP_EXEC_H */
