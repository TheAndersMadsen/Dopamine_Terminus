#ifndef JBSUP_LOG_H
#define JBSUP_LOG_H

#include "protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Ring buffer of the last 512 lines, optionally mirrored to a file and to
 * stderr. Thread safe. */
int log_init(const char *path, int to_stderr);
void log_line(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
/* Appends the `lines` most recent entries (NUL separated) to `out` as one blob. */
void log_tail(jbs_buf *out, unsigned lines);

#ifdef __cplusplus
}
#endif
#endif /* JBSUP_LOG_H */

/* Raw fallback sink, set before anything can fail (see log.c). */
void log_set_early_fd(int fd);
