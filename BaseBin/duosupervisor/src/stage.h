#ifndef JBSUP_STAGE_H
#define JBSUP_STAGE_H

#include "jbsup_protocol.h"
#include "tarx.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    unsigned mismatches;   /* files whose SHA-256 differs or that are not in the list */
    unsigned verified;     /* files whose SHA-256 matched */
    char first_mismatch[2 * JBSUP_PATH_MAX];
} stage_result;

#define STAGE_LIST_PREFIX "/var/jb/"

/* Opens the root directory (O_RDONLY|O_DIRECTORY|O_NOFOLLOW); creates it 0755
 * when `create` is set and it is missing. 0 or JBSUP_E_*. */
int stage_open_root(const char *root, int create, int *rootfd, char *err, size_t errsz);

/* Removes everything inside the root (the root directory stays). */
int stage_remove_all(int rootfd, char *err, size_t errsz);

/* Verifies the archive hash, validates every member, extracts (or only checks
 * when `dryrun`), re-hashes every file against the list at `list_path`. */
int stage_bootstrap(int rootfd, const char *tar_path, const char *list_path, const uint8_t expected_sha[32],
                    int dryrun, jbs_tar_stats *stats, stage_result *res, char *err, size_t errsz);

/* Re-hashes the staged tree against the list. */
int stage_verify(int rootfd, const char *list_path, stage_result *res, char *err, size_t errsz);

/* Creates / removes the .procursus_strapped marker. */
int stage_marker(int rootfd, int set, int *present);
/* Reads the payload identity line ("format=procursus-duo-rootless-1900-v1"). */
int stage_identity(int rootfd, char *line, size_t linesz);

#ifdef __cplusplus
}
#endif
#endif /* JBSUP_STAGE_H */
