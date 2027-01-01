#ifndef JBSUP_WATCH_H
#define JBSUP_WATCH_H

#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Exit-status observation for processes that are NOT our children (the
 * orphans of the ORPHAN exec route). Darwin: a kqueue EVFILT_PROC watcher
 * thread (root may watch any pid; NOTE_EXITSTATUS carries the status). Linux
 * (host tests only): pidfd_open + poll, exit status unknown. */
int watch_init(void);
int watch_add(pid_t pid); /* slot or -1 */
/* 0 = exited (*status, *known set), -1 = timeout. */
int watch_wait(int slot, int timeout_ms, int *status, int *known);
void watch_release(int slot);

#ifdef __cplusplus
}
#endif
#endif /* JBSUP_WATCH_H */
