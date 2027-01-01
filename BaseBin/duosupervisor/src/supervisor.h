/*
 * supervisor.h — duosupervisor internals (see jbsup_protocol.h for the wire
 * format and notes/swarm/B10-jailbreak-flow.md §1.5 for the design).
 */
#ifndef JBSUP_SUPERVISOR_H
#define JBSUP_SUPERVISOR_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const char *root;             /* jailbreak root, normally /var/jb             */
    const char *socket_path;      /* primary listener (app container tmp dir)     */
    const char *socket_jb_path;   /* optional second listener under the root      */
    const char *token_file;       /* 32 bytes, created by the app                  */
    const char *pid_file;         /* optional                                      */
    const char *log_path;         /* optional                                      */
    const char *allow_uids;       /* comma separated uids that may connect after
                                     the token check ("0,501"); empty = 0,501    */
    int allow_orphan;             /* advertise and use the orphan exec route       */
    int strict_root;              /* require realpath(root) == /private/var/jb     */
    int foreground_log;           /* also log to stderr                            */
} jbsup_config;

/* Runs the server until SHUTDOWN or a fatal error. Returns the exit code. */
int jbsup_run(const jbsup_config *cfg);

/* Runs the orphan-exec self test (one tool, WAIT semantics). Prints one line
 * "ORPHAN <tool> status=<n> ..." and returns 0 iff the status is 0. */
int jbsup_selftest_orphan(const char *tool);

#ifdef __cplusplus
}
#endif
#endif /* JBSUP_SUPERVISOR_H */
