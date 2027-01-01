/*
 * jbsup_protocol.h — wire protocol between the Dopamine app / jailbreak clients
 * and `duosupervisor`, the long-lived root supervisor of the SPTM-free Duo
 * jailbreak flow (notes/swarm/B10-jailbreak-flow.md §1.5).
 *
 * Pure C, no Foundation, no iOS-specific types: the same header is compiled
 * into the supervisor (BaseBin/duosupervisor) and into the Dopamine app
 * (Application/Dopamine/Exploits/terminus/duo). All integers on the wire are
 * little-endian and are encoded explicitly by protocol.c; no struct of this
 * header is ever memcpy'd to or from the socket.
 */
#ifndef JBSUP_PROTOCOL_H
#define JBSUP_PROTOCOL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define JBSUP_VERSION        1u
#define JBSUP_MAGIC          0x4A425331u /* "JBS1" when read little-endian */
#define JBSUP_HEADER_SIZE    24u
#define JBSUP_TOKEN_BYTES    32u
#define JBSUP_SHA256_BYTES   32u
#define JBSUP_PATH_MAX       1024u
#define JBSUP_PAYLOAD_MAX    (4u * 1024u * 1024u)
#define JBSUP_CHUNK_MAX      (256u * 1024u)
#define JBSUP_ARGV_MAX       64u
#define JBSUP_ENVP_MAX       128u
#define JBSUP_FDS_MAX        3u
#define JBSUP_LIST_MAX       65536u
#define JBSUP_READ_TIMEOUT_MS 60000u

/* Message types (u16 in the header). */
enum {
    JBSUP_MSG_AUTH              = 0x0001,
    JBSUP_MSG_HELLO             = 0x0002,
    JBSUP_MSG_STAGE_BOOTSTRAP   = 0x0010,
    JBSUP_MSG_VERIFY_BOOTSTRAP  = 0x0011,
    JBSUP_MSG_BOOTSTRAP_STATUS  = 0x0012,
    JBSUP_MSG_SET_MARKER        = 0x0013,
    JBSUP_MSG_EXEC              = 0x0020,
    JBSUP_MSG_WAIT              = 0x0021,
    JBSUP_MSG_FILE_WRITE        = 0x0030,
    JBSUP_MSG_FILE_READ         = 0x0031,
    JBSUP_MSG_FILE_STAT         = 0x0032,
    JBSUP_MSG_FILE_DELETE       = 0x0033,
    JBSUP_MSG_MKDIR             = 0x0034,
    JBSUP_MSG_CHOWN             = 0x0035,
    JBSUP_MSG_CHMOD             = 0x0036,
    JBSUP_MSG_SYMLINK           = 0x0037,
    JBSUP_MSG_LIST_DIR          = 0x0038,
    JBSUP_MSG_RENAME            = 0x0039,
    JBSUP_MSG_PKG_INSTALL       = 0x0040,
    JBSUP_MSG_PKG_REMOVE        = 0x0041,
    JBSUP_MSG_PKG_CONFIGURE_ALL = 0x0042,
    JBSUP_MSG_PKG_QUERY         = 0x0043,
    JBSUP_MSG_SET_STATE         = 0x0050,
    JBSUP_MSG_SHUTDOWN          = 0x0051,
    JBSUP_MSG_LOG_TAIL          = 0x0052,
};

/* Status codes (u32 in the header, sign-extended). */
enum {
    JBSUP_OK                = 0,
    JBSUP_E_INVAL           = -1,  /* malformed frame or payload            */
    JBSUP_E_AUTH            = -2,  /* bad token or peer uid                 */
    JBSUP_E_NOT_LAUNCHD_PARENT = -3, /* exec needs launchd as parent (before blessing) */
    JBSUP_E_NOT_STAGED      = -4,  /* /var/jb not staged/verified           */
    JBSUP_E_IO              = -5,  /* see payload for errno                 */
    JBSUP_E_HASH_MISMATCH   = -6,
    JBSUP_E_EXISTS          = -7,
    JBSUP_E_NOT_FOUND       = -8,
    JBSUP_E_TOO_LARGE       = -9,
    JBSUP_E_NOT_SUPPORTED   = -10,
    JBSUP_E_BUSY            = -11,
    JBSUP_E_EXEC_FAILED     = -12, /* posix_spawn/fork failed; errno in payload */
    JBSUP_E_TIMEOUT         = -13,
    JBSUP_E_VERSION         = -14,
    JBSUP_E_REFUSED         = -15, /* policy refusal (path outside root, unsafe member, ...) */
};

/* EXEC flags. */
#define JBSUP_EXEC_WAIT       0x0001u /* reply with a second message carrying the wait status */
#define JBSUP_EXEC_ORPHAN     0x0002u /* route: fork M, M forks J and exits, J execs (p_ppid becomes 1) */
#define JBSUP_EXEC_DIRECT     0x0004u /* route: plain child of the supervisor (needs blessing)   */
#define JBSUP_EXEC_PASS_FDS   0x0010u /* SCM_RIGHTS: stdin, stdout, stderr follow this message   */
#define JBSUP_EXEC_CAPTURE    0x0020u /* supervisor captures stdout+stderr and returns it        */

/* STAGE_BOOTSTRAP flags. */
#define JBSUP_STAGE_DRYRUN    0x0001u
#define JBSUP_STAGE_FORCE     0x0002u /* remove an existing tree inside root first */

/* File op flags. */
#define JBSUP_FILE_CREATE     0x0001u
#define JBSUP_FILE_TRUNC      0x0002u
#define JBSUP_FILE_APPEND     0x0004u
#define JBSUP_FILE_EXCL       0x0008u
#define JBSUP_FILE_SET_OWNER  0x0010u /* apply uid/gid after writing */
#define JBSUP_FILE_SET_MODE   0x0020u
#define JBSUP_MKDIR_RECURSIVE 0x0001u
#define JBSUP_OP_RECURSIVE    0x0001u
#define JBSUP_DELETE_RECURSIVE JBSUP_OP_RECURSIVE

/* Capability bitmap (HELLO reply, SET_STATE reply). */
#define JBSUP_CAP_DIRECT_EXEC 0x00000001u /* supervisor's own children may exec untrusted binaries (blessing) */
#define JBSUP_CAP_ORPHAN_EXEC 0x00000002u /* orphan route available                                   */
#define JBSUP_CAP_STAGED      0x00000004u
#define JBSUP_CAP_VERIFIED    0x00000008u
#define JBSUP_CAP_MARKED      0x00000010u /* .procursus_strapped present                               */
#define JBSUP_CAP_BUSY        0x00000020u /* a staging or package operation is running                 */
#define JBSUP_CAP_SOCK_JB     0x00000040u /* second listener under /var/jb/run is up                   */

/* SET_STATE flags (client -> supervisor). */
#define JBSUP_STATE_BLESSED   0x00000001u /* client claims blessing; supervisor re-tests DIRECT exec */

/* Payload primitives, in order, as encoded by protocol.c:
 *   u8 u16 u32 u64  little-endian
 *   str             u32 length (including NUL, <= JBSUP_PATH_MAX*2) + bytes + NUL
 *   blob            u32 length + bytes
 *   blob32          32 raw bytes (tokens, SHA-256)
 *
 * Payload layouts:
 *   AUTH              token=blob32, uid=u32, proto=u32
 *   HELLO reply       version=u32 pid=u32 uid=u32 caps=u32 root=str socket=str
 *   STAGE_BOOTSTRAP   tar=str tar_sha256=blob32 list=str flags=u32
 *     reply           flags=u32 members=u32 files=u32 dirs=u32 symlinks=u32 mismatches=u32 bytes=u64 first=str
 *   VERIFY_BOOTSTRAP  -
 *     reply           checked=u32 mismatches=u32 first=str
 *   BOOTSTRAP_STATUS  -
 *     reply           caps=u32 marker=u8 root=str identity=str
 *   SET_MARKER        set=u8
 *   EXEC              flags=u32 argc=u32 argv=str[argc] envc=u32 envp=str[envc] nfds=u8 log=str("" = none)
 *     reply           pid=s32 errno=u32 ; then (WAIT) WAIT reply
 *   WAIT              pid=s32 timeout_ms=u32
 *     reply           wait_status=s32 timed_out=u8 errno=u32
 *   FILE_WRITE        path=str mode=u32 uid=u32 gid=u32 flags=u32 offset=u64 data=blob
 *     reply           written=u64
 *   FILE_READ         path=str offset=u64 len=u32
 *     reply           offset=u64 data=blob (empty = EOF)
 *   FILE_STAT         path=str
 *     reply           type=u8 mode=u32 uid=u32 gid=u32 size=u64 mtime=u64
 *   FILE_DELETE       path=str flags=u32
 *   MKDIR             path=str mode=u32 flags=u32 uid=u32 gid=u32
 *   CHOWN             path=str uid=u32 gid=u32 flags=u32
 *   CHMOD             path=str mode=u32 flags=u32
 *   SYMLINK           target=str path=str
 *   LIST_DIR          path=str
 *     reply           count=u32 names=blob (NUL separated)
 *   RENAME            from=str to=str
 *   PKG_*             arg=str (deb path, package name, or dpkg-query arguments)
 *     reply           wait_status=s32 output=blob
 *   SET_STATE         flags=u32
 *     reply           caps=u32
 *   LOG_TAIL          lines=u32
 *     reply           text=blob
 *   SHUTDOWN          -
 */

/* Fixed marker and layout names the supervisor and the app agree on. */
#define JBSUP_MARKER_RELATIVE_PATH ".procursus_strapped"
#define JBSUP_IDENTITY_RELATIVE_PATH "usr/share/duo-procursus/payload-format.txt"
#define JBSUP_IDENTITY_LINE "format=procursus-duo-rootless-1900-v1"
#define JBSUP_SOCKET_NAME "jbsupervisor.sock"

/* Header field offsets (for readers that do not use protocol.c). */
#define JBSUP_OFF_MAGIC        0u
#define JBSUP_OFF_VERSION      4u
#define JBSUP_OFF_TYPE         6u
#define JBSUP_OFF_PAYLOAD_LEN  8u
#define JBSUP_OFF_FLAGS        12u
#define JBSUP_OFF_SEQ          16u
#define JBSUP_OFF_STATUS       20u

#ifdef __cplusplus
}
#endif
#endif /* JBSUP_PROTOCOL_H */
