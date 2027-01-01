#include "log.h"

#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define LOG_RING 512

static struct {
    char *lines[LOG_RING];
    unsigned count;
    unsigned next;
    FILE *file;
    int to_stderr;
    pthread_mutex_t mu;
} g = { .mu = PTHREAD_MUTEX_INITIALIZER };

// Fallback sink for the lines logged before (or because) the main log could not
// be opened: a raw, unbuffered fd supplied on the command line. Without it a
// sandbox denial at the first file access made the supervisor vanish silently.
static int g_early = -1;

void log_set_early_fd(int fd)
{
    g_early = fd;
}

int log_init(const char *path, int to_stderr)
{
    if (path) {
        g.file = fopen(path, "a");
        if (!g.file) return -1;
    }
    g.to_stderr = to_stderr;
    return 0;
}

void log_line(const char *fmt, ...)
{
    char buf[2048];
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    int n = snprintf(buf, sizeof(buf), "%02d:%02d:%02d ", tm.tm_hour, tm.tm_min, tm.tm_sec);
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf + n, sizeof(buf) - (size_t)n - 1, fmt, ap);
    va_end(ap);
    pthread_mutex_lock(&g.mu);
    if (g.file) {
        fputs(buf, g.file);
        fputc('\n', g.file);
        fflush(g.file);
    } else if (g_early >= 0) {
        size_t len = strlen(buf);
        if (len < sizeof(buf)) buf[len++] = '\n';
        ssize_t ignored = write(g_early, buf, len);
        (void)ignored;
    }
    if (g.to_stderr) {
        fputs(buf, stderr);
        fputc('\n', stderr);
    }
    free(g.lines[g.next]);
    g.lines[g.next] = strdup(buf);
    g.next = (g.next + 1) % LOG_RING;
    if (g.count < LOG_RING) g.count++;
    pthread_mutex_unlock(&g.mu);
}

void log_tail(jbs_buf *out, unsigned lines)
{
    if (lines > LOG_RING) lines = LOG_RING;
    char *copy[LOG_RING];
    unsigned avail, start;
    pthread_mutex_lock(&g.mu);
    avail = g.count < lines ? g.count : lines;
    start = (g.next + LOG_RING - avail) % LOG_RING;
    for (unsigned i = 0; i < avail; i++) {
        const char *l = g.lines[(start + i) % LOG_RING];
        copy[i] = l ? strdup(l) : NULL;
    }
    pthread_mutex_unlock(&g.mu);
    jbs_buf text = {0};
    for (unsigned i = 0; i < avail; i++) {
        if (copy[i]) jbs_buf_blob(&text, copy[i], strlen(copy[i]) + 1);
        free(copy[i]);
    }
    jbs_buf_blob(out, text.data, text.len);
    jbs_buf_free(&text);
}
