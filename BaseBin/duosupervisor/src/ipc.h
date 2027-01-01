/*
 * ipc.h — socket server of duosupervisor (ipc.c).
 */
#ifndef JBSUP_IPC_H
#define JBSUP_IPC_H

#include "jbsup_protocol.h"
#include "supervisor.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

int jbsup_server(const jbsup_config *cfg, const uint8_t *token, size_t token_len);

#ifdef __cplusplus
}
#endif
#endif /* JBSUP_IPC_H */
