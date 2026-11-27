/* SPDX-License-Identifier: GPL-2.0-or-later
 * Numeric contract: docs/constraint.md. Change both and their tests together.
 */
#ifndef MGMT_LIMITS_H
#define MGMT_LIMITS_H
#define MGMT_PSS_KIB 20480
#define MGMT_KDF_KIB 19456
#define MGMT_KDF_MAX_KIB 32768
#define MGMT_KDF_PASSES 2
#define MGMT_KDF_LANES 1
#define MGMT_AUTH_ACTIVE 1
#define MGMT_AUTH_WAITING 1
#define MGMT_SESSION_SECONDS 900
#define MGMT_CONFIRM_SECONDS 90
#define MGMT_APPLY_SECONDS 30
#define MGMT_KDF_SECONDS 12
#define MGMT_QUEUE_SECONDS 12
#define MGMT_SESSIONS 8
#define MGMT_SSE_CLIENTS 4
#define MGMT_SSE_QUEUE 2
#define MGMT_SAMPLE_MS 1000
#define MGMT_IPC_MAX 16384
#define MGMT_BODY_MAX 65536
#define MGMT_AUTH_BODY_MAX 4096
#define MGMT_PASSWORD_MAX 256
#define MGMT_HTTP_CLIENTS 16
#define MGMT_HEADER_MAX 8192
#define MGMT_IPC_CLIENTS 32
#define MGMT_JSON_TOKENS 2048
#define MGMT_HTTPS_PORT 8443
#endif
