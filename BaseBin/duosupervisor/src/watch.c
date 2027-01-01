#include "watch.h"

#include "util.h"

#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <string.h>
#include <unistd.h>

#ifndef __APPLE__
#include <sys/syscall.h> /* SYS_pidfd_open, Linux only */
#endif

#ifdef __APPLE__
#include <sys/event.h>
#include <time.h>
#endif

#define MAX_WATCH 256

typedef struct {
    pid_t pid;
    int done;
    int known;
    int status; /* wait(2) status */
    int pidfd;  /* Linux only */
} watch_t;

static watch_t g_watch[MAX_WATCH];
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
#ifdef __APPLE__
static pthread_cond_t g_cv = PTHREAD_COND_INITIALIZER;
static int g_kq = -1;
#endif

#ifdef __APPLE__
static void *watch_thread(void *arg)
{
    (void)arg;
    struct kevent ev[16];
    for (;;) {
        int n = kevent(g_kq, NULL, 0, ev, 16, NULL);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        pthread_mutex_lock(&g_mu);
        for (int i = 0; i < n; i++) {
            for (int s = 0; s < MAX_WATCH; s++) {
                if (g_watch[s].pid == (pid_t)ev[i].ident && !g_watch[s].done) {
                    g_watch[s].done = 1;
                    g_watch[s].known = (ev[i].flags & NOTE_EXITSTATUS) ? 1 : 0;
                    g_watch[s].status = (int)ev[i].data;
                }
            }
        }
        pthread_cond_broadcast(&g_cv);
        pthread_mutex_unlock(&g_mu);
    }
    return NULL;
}
#endif

int watch_init(void)
{
#ifdef __APPLE__
    g_kq = kqueue();
    if (g_kq < 0) return -1;
    set_cloexec(g_kq);
    pthread_t t;
    if (pthread_create(&t, NULL, watch_thread, NULL) != 0) return -1;
    pthread_detach(t);
#endif
    return 0;
}

int watch_add(pid_t pid)
{
    int slot = -1;
    pthread_mutex_lock(&g_mu);
    for (int s = 0; s < MAX_WATCH; s++) {
        if (g_watch[s].pid == 0) {
            slot = s;
            break;
        }
    }
    if (slot >= 0) {
        memset(&g_watch[slot], 0, sizeof(g_watch[slot]));
        g_watch[slot].pid = pid; /* reserve under the lock */
    }
    pthread_mutex_unlock(&g_mu);
    if (slot < 0) return -1;
    g_watch[slot].pidfd = -1;
#ifdef __APPLE__
    struct kevent ev;
    EV_SET(&ev, (uintptr_t)pid, EVFILT_PROC, EV_ADD | EV_ENABLE, NOTE_EXIT | NOTE_EXITSTATUS, 0, NULL);
    if (kevent(g_kq, &ev, 1, NULL, 0, NULL) != 0) {
        g_watch[slot].pid = 0;
        return -1;
    }
#else
    g_watch[slot].pidfd = (int)syscall(SYS_pidfd_open, pid, 0);
    if (g_watch[slot].pidfd < 0) {
        g_watch[slot].pid = 0;
        return -1;
    }
    set_cloexec(g_watch[slot].pidfd);
#endif
    return slot;
}

int watch_wait(int slot, int timeout_ms, int *status, int *known)
{
    if (slot < 0 || slot >= MAX_WATCH) return -1;
    uint64_t deadline = now_ms() + (uint64_t)timeout_ms;
#ifdef __APPLE__
    pthread_mutex_lock(&g_mu);
    while (!g_watch[slot].done) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_nsec += 200000000;
        if (ts.tv_nsec >= 1000000000) {
            ts.tv_sec++;
            ts.tv_nsec -= 1000000000;
        }
        pthread_cond_timedwait(&g_cv, &g_mu, &ts);
        if (!g_watch[slot].done && now_ms() > deadline) {
            pthread_mutex_unlock(&g_mu);
            return -1;
        }
    }
    *status = g_watch[slot].status;
    *known = g_watch[slot].known;
    pthread_mutex_unlock(&g_mu);
    return 0;
#else
    struct pollfd pfd = { .fd = g_watch[slot].pidfd, .events = POLLIN, .revents = 0 };
    for (;;) {
        int r = poll(&pfd, 1, 200);
        if (r < 0 && errno == EINTR) continue;
        if (r > 0) {
            *status = -1;
            *known = 0;
            return 0;
        }
        if (now_ms() > deadline) return -1;
    }
#endif
}

void watch_release(int slot)
{
    if (slot < 0 || slot >= MAX_WATCH) return;
#ifdef __APPLE__
    struct kevent ev;
    EV_SET(&ev, (uintptr_t)g_watch[slot].pid, EVFILT_PROC, EV_DELETE, 0, 0, NULL);
    kevent(g_kq, &ev, 1, NULL, 0, NULL);
#else
    if (g_watch[slot].pidfd >= 0) close(g_watch[slot].pidfd);
#endif
    g_watch[slot].pid = 0;
}
