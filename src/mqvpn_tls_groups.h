// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * mqvpn_tls_groups.h — TLS key-exchange groups of the xquic engines
 */
#ifndef MQVPN_TLS_GROUPS_H
#define MQVPN_TLS_GROUPS_H

#include "mqvpn_internal.h"

/* The groups both ends offer, most preferred first: the post-quantum hybrid
 * X25519MLKEM768, then the classical ones of XQC_TLS_GROUPS.
 *
 * The order matters to peers that do not know the hybrid. xquic's server
 * never completes a TLS 1.3 HelloRetryRequest, so it must pick a group the
 * client sent a key share for. BoringSSL's server picks by its own order, and
 * its client sends two shares: its first group and its first classical one.
 * Releases without the hybrid put P-256 first, on both ends, so P-256 must
 * stay the first classical group here. */
#define MQVPN_TLS_GROUPS "X25519MLKEM768:P-256:X25519:P-384:P-521"

/* Name of the group that ssl (an SSL *, after the handshake) negotiated, for
 * the log: "X25519MLKEM768", "P-256", ... or "unknown". */
MQVPN_INTERNAL const char *mqvpn_tls_group_name(const void *ssl);

#endif /* MQVPN_TLS_GROUPS_H */
