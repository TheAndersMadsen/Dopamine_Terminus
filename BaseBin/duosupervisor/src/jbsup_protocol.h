/*
 * jbsup_protocol.h — wire protocol between the Dopamine app / jailbreak clients
 * and `duosupervisor`, the long-lived root supervisor of the SPTM-free Duo
 * jailbreak flow (notes/swarm/B10-jailbreak-flow.md §1.5).
 *
 * Pure C, no Foundation, no iOS-specific types: the same header is compiled
 * into the supervisor (BaseBin/duosupervisor) and into the Dopamine app
 * (Application/Dopamine/Exploits/terminus/rc/supervisor). All integers on the wire are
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
    JBSUP_MSG_ABOUT             = 0x0003, /* multi-line status text (see about)  */
    JBSUP_MSG_STAGE_BOOTSTRAP   = 0x0010,
    JBSUP_MSG_VERIFY_BOOTSTRAP  = 0x0011,
    JBSUP_MSG_BOOTSTRAP_STATUS  = 0x0012,
    JBSUP_MSG_SET_MARKER        = 0x0013,
    JBSUP_MSG_EXEC              = 0x0020,
    JBSUP_MSG_WAIT              = 0x0021, /* wait for a job started without EXEC_WAIT */
    JBSUP_MSG_EXEC_RELEASE      = 0x0022, /* second phase of EXEC with the p_ppid shim */
    JBSUP_MSG_EXEC_RELEASE_WAIT = 0x0023, /* same, then waits and replies like WAIT */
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
    JBSUP_MSG_SHUTDOWN          = 0x0051,
    JBSUP_MSG_LOG_TAIL          = 0x0052,
};

/* Status codes (u32 in the header, sign-extended). */
enum {
    JBSUP_OK                = 0,
    JBSUP_E_INVAL           = -1,  /* malformed frame or payload            */
    JBSUP_E_AUTH            = -2,  /* bad token or peer uid                 */
    JBSUP_E_NOT_LAUNCHD_PARENT = -3, /* DIRECT exec denied by the Sandbox exec hook (EPERM) */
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

/* EXEC flags. Exactly one route flag (SHIM / ORPHAN / DIRECT); default SHIM.
 * On iOS 27.2.1 (24B91034) the Sandbox exec hook lets an untrusted image
 * exec only when the exec'ing process has p_ppid == 1 (B9 §1). The supervisor
 * is a launchd child, but ITS children are not: every route below exists to
 * give the exec'ing process p_ppid == 1. Nothing gives depth 2: a tool that
 * the exec'ed process spawns itself is denied (B9 §2), until a real SPTM
 * bypass exists. */
#define JBSUP_EXEC_WAIT       0x0001u /* reply with a second message carrying the wait status */
#define JBSUP_EXEC_ORPHAN     0x0002u /* route: fork M, M forks J and exits, J execs once reparented (no kernel write; untested on the Duo) */
#define JBSUP_EXEC_DIRECT     0x0004u /* route: plain posix_spawn child (expected EPERM; diagnostic only) */
#define JBSUP_EXEC_SHIM       0x0008u /* route: two-phase p_ppid shim, see EXEC_RELEASE */
#define JBSUP_EXEC_PASS_FDS   0x0010u /* SCM_RIGHTS: stdin, stdout, stderr follow this message   */
#define JBSUP_EXEC_CAPTURE    0x0020u /* supervisor captures stdout+stderr and returns it        */
#define JBSUP_EXEC_SELF       0x0040u /* route: NO fork. The supervisor execve's the tool in its own
                                       * process, which is a launchd child, so the exec hook's p_ppid
                                       * rule holds with no kernel write. The supervisor is gone
                                       * afterwards; the tool's stdout+stderr go to outpath=str,
                                       * sent after cwd. There is no exit status (launchd reaps). */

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

/* Capability bitmap (HELLO reply). No "blessing" bit exists: flipping the
 * AMFI identity byte needs a kernel call (_zalloc_ro_mut) that RemoteCall
 * does not provide (B7 §1.6, B9 §3.2). */
#define JBSUP_CAP_RESERVED0   0x00000001u
#define JBSUP_CAP_ORPHAN_EXEC 0x00000002u /* orphan route compiled in (untested on the Duo)          */
#define JBSUP_CAP_STAGED      0x00000004u
#define JBSUP_CAP_VERIFIED    0x00000008u
#define JBSUP_CAP_MARKED      0x00000010u /* .procursus_strapped present                               */
#define JBSUP_CAP_BUSY        0x00000020u /* a staging or package operation is running                 */
#define JBSUP_CAP_SOCK_JB     0x00000040u /* second listener under /var/jb/run is up                   */
#define JBSUP_CAP_SHIM_EXEC    0x00000080u /* two-phase EXEC / EXEC_RELEASE (p_ppid shim) available     */
#define JBSUP_CAP_ROOT         0x00000100u /* running as uid 0                                          */
#define JBSUP_CAP_LAUNCHD_CHILD 0x00000200u /* getppid() == 1 (spawned by launchd)                      */
#define JBSUP_CAP_PROOF        0x00000400u /* proof file written                                         */
#define JBSUP_CAP_TOKEN        0x00000800u /* token file loaded (AUTH mandatory)                         */

/* Proof file the supervisor writes at start when it is root. */
#define JBSUP_PROOF_PATH "/private/var/mobile/Library/Logs/duo_root_proof"
/* Socket paths: /tmp before the bootstrap exists, /private/var/jb/run after. */
#define JBSUP_SOCKET_TMP "/tmp/duosupervisor.sock"
#define JBSUP_SOCKET_JB "/private/var/jb/run/duosupervisor.sock"
#define JBSUP_CALLBACK_PATH "/tmp/duosupervisor.callback" /* app writes a socket path here; supervisor connects to it */

/* Payload primitives, in order, as encoded by protocol.c:
 *   u8 u16 u32 u64  little-endian
 *   str             u32 length (including NUL, <= JBSUP_PATH_MAX*2) + bytes + NUL
 *   blob            u32 length + bytes
 *   blob32          32 raw bytes (tokens, SHA-256)
 *
 * Payload layouts:
 *   AUTH              token=blob32, uid=u32, proto=u32
 *   HELLO reply       version=u32 pid=u32 uid=u32 caps=u32 root=str socket=str
 *   ABOUT             -
 *     reply           text=blob (NUL separated lines: key=value)
 *   STAGE_BOOTSTRAP   tar=str tar_sha256=blob32 list=str flags=u32
 *     reply           flags=u32 members=u32 files=u32 dirs=u32 symlinks=u32 mismatches=u32 bytes=u64 first=str
 *   VERIFY_BOOTSTRAP  -
 *     reply           checked=u32 mismatches=u32 first=str
 *   BOOTSTRAP_STATUS  -
 *     reply           caps=u32 marker=u8 root=str identity=str
 *   SET_MARKER        set=u8
 *   EXEC              flags=u32 argc=u32 argv=str[argc] envc=u32 envp=str[envc] cwd=str
 *     reply           pid=s32 errno=u32 pending=u8 output=blob
 *       DIRECT / ORPHAN: pid = exec'ing process, pending = 0.
 *       SHIM: the supervisor forked pid, which is stopped before exec; the
 *       client now sets that pid's p_ppid to 1 (krw_duo_patch_proc_ppid) and
 *       sends EXEC_RELEASE. Without EXEC_WAIT the status arrives later through WAIT.
 *   EXEC_RELEASE      pid=s32 cancel=u8
 *     reply           errno=u32 wait_status=s32 timed_out=u8 output=blob
 *       cancel != 0 kills the stopped child instead of letting it exec.
 *   WAIT              pid=s32 timeout_ms=u32
 *     reply           wait_status=s32 timed_out=u8 errno=u32 output=blob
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
 *   LOG_TAIL          lines=u32
 *     reply           text=blob
 *   SHUTDOWN          -
 */

/* Fixed marker and layout names the supervisor and the app agree on. */
#define JBSUP_MARKER_RELATIVE_PATH ".procursus_strapped"
#define JBSUP_IDENTITY_RELATIVE_PATH "usr/share/duo-procursus/payload-format.txt"
#define JBSUP_IDENTITY_LINE "format=procursus-duo-rootless-1900-v1"
#define JBSUP_SOCKET_NAME "duosupervisor.sock"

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
