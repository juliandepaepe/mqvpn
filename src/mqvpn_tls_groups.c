// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* before anything that includes <windows.h>: wincrypt.h defines X509_NAME */
#include <openssl/ssl.h>

#include "mqvpn_tls_groups.h"

const char *
mqvpn_tls_group_name(const void *ssl)
{
    const char *name = ssl ? SSL_get_group_name(SSL_get_group_id(ssl)) : NULL;
    return name ? name : "unknown";
}
