// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * test_tls_groups.c - the TLS key exchange between an mqvpn client and server
 * (src/mqvpn_tls_groups.h)
 *
 * Two current ends use the post-quantum hybrid X25519MLKEM768. A current end
 * and one of a release without it must still connect, with a classical group
 * and without a TLS 1.3 HelloRetryRequest, which xquic's server never
 * completes. The hybrid's key share makes the ClientHello larger than one
 * datagram, so the tunnel must also come up when one of those datagrams is
 * lost or they arrive in the wrong order.
 *
 * The client and the server run in one process, joined by an in-memory link
 * and on a virtual clock (mqvpn_clock_test_sources): no socket, no sleep. The
 * linker wraps xqc_engine_create(), which gives one end another release's
 * group list.
 */

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include <xquic/xquic.h>

#include "libmqvpn.h"
#include "mqvpn_internal.h"
#include "mqvpn_tls_groups.h"

#define SEC      1000000ULL
#define DELAY_US 10000ULL   /* one-way delay of the link */
#define START_US (1 * SEC)  /* the virtual CLOCK_BOOTTIME at the start */
#define RUN_US   (20 * SEC) /* how long the tunnel may take to come up */
/* Without loss: 10 round trips, far below a retransmission of the hello. */
#define PROMPT_US (20 * DELAY_US)

/* Every mqvpn release before the hybrid, on both ends. */
#define GROUPS_OLD XQC_TLS_GROUPS
/* OpenMPTCProuter's mqvpn since 0.21.0+20261203. */
#define GROUPS_OMR_CLIENT "X25519MLKEM768:X25519"
#define GROUPS_OMR_SERVER "X25519MLKEM768:P-256:X25519:P-384:P-521"

#define HYBRID "X25519MLKEM768"

static int g_failed;

/* ── The group list of each end ── */

static const char *g_cli_groups, *g_srv_groups; /* NULL: what mqvpn sets */

xqc_engine_t *__real_xqc_engine_create(xqc_engine_type_t type, const xqc_config_t *config,
                                       const xqc_engine_ssl_config_t *ssl,
                                       const xqc_engine_callback_t *cbs,
                                       const xqc_transport_callbacks_t *tcbs,
                                       void *user_data);
xqc_engine_t *__wrap_xqc_engine_create(xqc_engine_type_t type, const xqc_config_t *config,
                                       const xqc_engine_ssl_config_t *ssl,
                                       const xqc_engine_callback_t *cbs,
                                       const xqc_transport_callbacks_t *tcbs,
                                       void *user_data);

xqc_engine_t *
__wrap_xqc_engine_create(xqc_engine_type_t type, const xqc_config_t *config,
                         const xqc_engine_ssl_config_t *ssl,
                         const xqc_engine_callback_t *cbs,
                         const xqc_transport_callbacks_t *tcbs, void *user_data)
{
    const char *groups = type == XQC_ENGINE_CLIENT ? g_cli_groups : g_srv_groups;
    xqc_engine_ssl_config_t s = *ssl;
    if (groups) s.groups = (char *)groups; /* xquic copies it */
    return __real_xqc_engine_create(type, config, &s, cbs, tcbs, user_data);
}

/* ── Virtual clock ── */

static uint64_t g_now; /* virtual CLOCK_BOOTTIME, us */

static uint64_t
boot_us(void)
{
    return g_now;
}

static uint64_t
wall_us(void)
{
    return UINT64_C(1767225600000000) + g_now; /* 2026-01-01 */
}

/* ── The link: one FIFO, since both directions have the same delay ── */

typedef struct pkt_s {
    struct pkt_s *next;
    uint64_t at; /* delivery time */
    int to_server;
    size_t len;
    uint8_t data[];
} pkt_t;

enum { DROP_NONE = -1 };

static pkt_t *g_head, **g_tail;
static struct sockaddr_in g_srv_addr, g_cli_addr;
static int g_drop;       /* the client datagram to lose, or DROP_NONE */
static int g_swap_first; /* 1: the client's first two datagrams swap places */
static int g_cli_sent;   /* client datagrams so far */
static int g_hello_pkts; /* ... of them before the server's first answer */
static int g_srv_sent;

static void
link_send(int to_server, const mqvpn_datagram_t *bufs, unsigned n)
{
    for (unsigned i = 0; i < n; i++) {
        if (to_server) {
            if (g_srv_sent == 0) g_hello_pkts++;
            if (g_cli_sent++ == g_drop) continue;
        } else {
            g_srv_sent++;
        }
        pkt_t *p = malloc(sizeof(*p) + bufs[i].len);
        if (p == NULL) abort();
        p->next = NULL;
        p->at = g_now + DELAY_US;
        p->to_server = to_server;
        p->len = bufs[i].len;
        memcpy(p->data, bufs[i].data, bufs[i].len);
        if (to_server && g_swap_first && g_cli_sent == 2 && g_head && !g_head->next) {
            p->next = g_head; /* g_tail stays: the first datagram is now last */
            g_head = p;
            continue;
        }
        *g_tail = p;
        g_tail = &p->next;
    }
}

static int
cli_send(void *ctx, const mqvpn_datagram_t *bufs, unsigned n, const struct sockaddr *peer,
         socklen_t peer_len)
{
    (void)ctx;
    (void)peer;
    (void)peer_len;
    link_send(1, bufs, n);
    return (int)n;
}

static int
srv_send(void *ctx, mqvpn_server_tx_scope_t scope, const mqvpn_datagram_t *bufs,
         unsigned n, const struct sockaddr *peer, socklen_t peer_len)
{
    (void)ctx;
    (void)scope;
    (void)peer;
    (void)peer_len;
    link_send(0, bufs, n);
    return (int)n;
}

/* ── Callbacks ── */

static int g_tunnel_up;
static char g_cli_group[32], g_srv_group[32]; /* as each end's log names it */

static void
group_from_log(const char *msg, char out[32])
{
    static const char mark[] = "key exchange ";
    const char *p = strstr(msg, mark);
    if (p == NULL) return;
    p += sizeof(mark) - 1;
    size_t n = strcspn(p, ")");
    snprintf(out, 32, "%.*s", (int)(n < 31 ? n : 31), p);
}

static void
cli_log(mqvpn_log_level_t level, const char *msg, void *ctx)
{
    (void)level;
    (void)ctx;
    group_from_log(msg, g_cli_group);
}

static void
srv_log(mqvpn_log_level_t level, const char *msg, void *ctx)
{
    (void)level;
    (void)ctx;
    group_from_log(msg, g_srv_group);
}

static void
tun_out(const uint8_t *pkt, size_t len, void *ctx)
{
    (void)pkt;
    (void)len;
    (void)ctx;
}

static void
cli_tunnel_ready(const mqvpn_tunnel_info_t *info, void *ctx)
{
    (void)info;
    (void)ctx;
    g_tunnel_up = 1;
}

static void
srv_tunnel_ready(const mqvpn_tunnel_info_t *info, void *ctx)
{
    (void)info;
    (void)ctx;
}

/* ── The run ── */

static void
must(int ok, const char *what)
{
    if (ok) return;
    printf("FAIL: %s\n", what);
    exit(1);
}

static void
set_addr(struct sockaddr_in *a, const char *ip, int port)
{
    memset(a, 0, sizeof(*a));
    a->sin_family = AF_INET;
    a->sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, ip, &a->sin_addr);
}

static void
common_config(mqvpn_config_t *cfg)
{
    mqvpn_config_set_auth_key(cfg, "tls-groups-psk-0123456789abcdef0123456789abcdef");
    mqvpn_config_set_log_level(cfg, MQVPN_LOG_INFO);
}

static uint64_t
timer_at(int next_timer_ms)
{
    return g_now + (uint64_t)(next_timer_ms > 0 ? next_timer_ms : 1) * 1000;
}

static uint64_t
client_tick(mqvpn_client_t *c)
{
    mqvpn_interest_t in = {.struct_size = sizeof(in)};
    mqvpn_client_tick(c);
    mqvpn_client_get_interest(c, &in);
    return timer_at(in.next_timer_ms);
}

static uint64_t
server_tick(mqvpn_server_t *s)
{
    mqvpn_interest_t in = {.struct_size = sizeof(in)};
    mqvpn_server_tick(s);
    mqvpn_server_get_interest(s, &in);
    return timer_at(in.next_timer_ms);
}

/* Connects a client to a server. Returns the virtual time the tunnel took to
 * come up, or 0 if it did not within RUN_US. */
static uint64_t
connect_once(const char *cli_groups, const char *srv_groups, int drop, int swap_first)
{
    g_cli_groups = cli_groups;
    g_srv_groups = srv_groups;
    g_drop = drop;
    g_swap_first = swap_first;
    g_cli_sent = g_srv_sent = g_hello_pkts = g_tunnel_up = 0;
    g_cli_group[0] = g_srv_group[0] = '\0';
    g_head = NULL;
    g_tail = &g_head;
    g_now = START_US;
    mqvpn_clock_test_sources(boot_us, wall_us);
    set_addr(&g_srv_addr, "10.255.0.1", 443);
    set_addr(&g_cli_addr, "10.1.0.2", 40000);

    mqvpn_config_t *scfg = mqvpn_config_new();
    must(scfg != NULL, "server config");
    mqvpn_config_set_listen(scfg, "10.255.0.1", 443);
    mqvpn_config_set_subnet(scfg, "10.0.0.0/24");
    mqvpn_config_set_tls_cert(scfg, TEST_CERT_FILE, TEST_KEY_FILE);
    common_config(scfg);
    mqvpn_server_callbacks_t scb = MQVPN_SERVER_CALLBACKS_INIT;
    scb.tun_output = tun_out;
    scb.tunnel_config_ready = srv_tunnel_ready;
    scb.log = srv_log;
    mqvpn_server_t *s = mqvpn_server_new(scfg, &scb, NULL);
    must(s != NULL, "mqvpn_server_new");
    static const mqvpn_server_transport_ops_t sops = {
        .struct_size = sizeof(mqvpn_server_transport_ops_t), .send = srv_send};
    must(mqvpn_server_set_transport(s, &sops, NULL, (const struct sockaddr *)&g_srv_addr,
                                    sizeof(g_srv_addr)) == MQVPN_OK,
         "server transport");
    must(mqvpn_server_start(s) == MQVPN_OK, "mqvpn_server_start");

    mqvpn_config_t *ccfg = mqvpn_config_new();
    must(ccfg != NULL, "client config");
    mqvpn_config_set_server(ccfg, "10.255.0.1", 443);
    mqvpn_config_set_insecure(ccfg, 1);
    mqvpn_config_set_reconnect(ccfg, 0, 5);
    common_config(ccfg);
    mqvpn_client_callbacks_t ccb = MQVPN_CLIENT_CALLBACKS_INIT;
    ccb.tun_output = tun_out;
    ccb.tunnel_config_ready = cli_tunnel_ready;
    ccb.log = cli_log;
    mqvpn_client_t *c = mqvpn_client_new(ccfg, &ccb, NULL);
    must(c != NULL, "mqvpn_client_new");
    static const mqvpn_path_ops_t pops = {.struct_size = sizeof(mqvpn_path_ops_t),
                                          .send = cli_send};
    mqvpn_path_desc_t d = {.struct_size = sizeof(d)};
    snprintf(d.iface, sizeof(d.iface), "wan0");
    memcpy(d.local_addr, &g_cli_addr, sizeof(g_cli_addr));
    d.local_addr_len = sizeof(g_cli_addr);
    mqvpn_path_handle_t path = mqvpn_client_add_path(c, &d, &pops, NULL, NULL);
    must(path >= 0, "mqvpn_client_add_path");
    must(mqvpn_client_set_server_addr(c, (const struct sockaddr *)&g_srv_addr,
                                      sizeof(g_srv_addr)) == MQVPN_OK,
         "server address");
    must(mqvpn_client_connect(c) == MQVPN_OK, "mqvpn_client_connect");

    uint64_t cli_at = client_tick(c), srv_at = server_tick(s);
    while (!g_tunnel_up && g_now < START_US + RUN_US) {
        g_now = cli_at < srv_at ? cli_at : srv_at;
        if (g_head != NULL && g_head->at < g_now) g_now = g_head->at;
        int got_srv = 0, got_cli = 0;
        while (g_head != NULL && g_head->at <= g_now) {
            pkt_t *p = g_head;
            g_head = p->next;
            if (g_head == NULL) g_tail = &g_head;
            if (p->to_server) {
                mqvpn_server_on_socket_recv(s, p->data, p->len,
                                            (const struct sockaddr *)&g_cli_addr,
                                            sizeof(g_cli_addr));
                got_srv = 1;
            } else {
                mqvpn_client_on_socket_recv(c, path, p->data, p->len,
                                            (const struct sockaddr *)&g_srv_addr,
                                            sizeof(g_srv_addr));
                got_cli = 1;
            }
            free(p);
        }
        if (got_srv || g_now >= srv_at) srv_at = server_tick(s);
        if (got_cli || g_now >= cli_at) cli_at = client_tick(c);
    }
    uint64_t took = g_tunnel_up ? g_now - START_US : 0;

    mqvpn_client_destroy(c);
    mqvpn_server_destroy(s);
    mqvpn_config_free(ccfg);
    mqvpn_config_free(scfg);
    while (g_head != NULL) {
        pkt_t *p = g_head;
        g_head = p->next;
        free(p);
    }
    mqvpn_clock_test_sources(NULL, NULL);
    return took;
}

/* The tunnel comes up within max_us and both logs name the group. */
static void
check(const char *name, const char *cli_groups, const char *srv_groups, int drop,
      int swap_first, const char *group, uint64_t max_us)
{
    uint64_t took = connect_once(cli_groups, srv_groups, drop, swap_first);
    /* The cases about the split hello are empty if it fits one datagram. */
    int hybrid_offered = cli_groups == NULL || strstr(cli_groups, HYBRID) != NULL;
    int split_ok = !hybrid_offered || g_hello_pkts >= 2;
    int ok = took != 0 && took <= max_us && split_ok && strcmp(g_cli_group, group) == 0 &&
             strcmp(g_srv_group, group) == 0;
    printf("  %-44s %s  (%s, %.0f ms, hello in %d)\n", name, ok ? "PASS" : "FAIL",
           g_srv_group[0] ? g_srv_group : "no handshake", took / 1e3, g_hello_pkts);
    if (!ok) {
        printf("    expected %s within %.0f ms; client log \"%s\", server log \"%s\"\n",
               group, max_us / 1e3, g_cli_group, g_srv_group);
        g_failed = 1;
    }
}

int
main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("test_tls_groups: key exchange between mqvpn releases\n");

    check("new client, new server", NULL, NULL, DROP_NONE, 0, HYBRID, PROMPT_US);
    check("old client, new server", GROUPS_OLD, NULL, DROP_NONE, 0, "P-256", PROMPT_US);
    check("new client, old server", NULL, GROUPS_OLD, DROP_NONE, 0, "P-256", PROMPT_US);
    check("OpenMPTCProuter client, new server", GROUPS_OMR_CLIENT, NULL, DROP_NONE, 0,
          HYBRID, PROMPT_US);
    check("new client, OpenMPTCProuter server", NULL, GROUPS_OMR_SERVER, DROP_NONE, 0,
          HYBRID, PROMPT_US);

    check("first datagram of the hello lost", NULL, NULL, 0, 0, HYBRID, RUN_US);
    check("second datagram of the hello lost", NULL, NULL, 1, 0, HYBRID, RUN_US);
    check("hello arrives in the wrong order", NULL, NULL, DROP_NONE, 1, HYBRID,
          PROMPT_US);

    printf("%s\n", g_failed ? "FAILED" : "all passed");
    return g_failed;
}
