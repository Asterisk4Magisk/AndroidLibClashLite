// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: LGPL-3.0

#include "../../go/native/flowmeta/owner_diag.h"
#include <pthread.h>
#include <stdatomic.h>
#ifdef __ANDROID__
#include <android/api-level.h>
#endif

int asterisk_android_api_level(void) {
#ifdef __ANDROID__
    return android_get_device_api_level();
#else
    return 0;
#endif
}

enum { UDP_QUERIES_PER_FAMILY = 4 };

struct socket_query {
    pthread_mutex_t lock;
    struct flow_owner_query query;
};

#define SOCKET_QUERY_INIT { .lock = PTHREAD_MUTEX_INITIALIZER }
static struct socket_query tcp_queries[2] = { SOCKET_QUERY_INIT, SOCKET_QUERY_INIT };
static struct socket_query udp_queries[2][UDP_QUERIES_PER_FAMILY] = {
    { SOCKET_QUERY_INIT, SOCKET_QUERY_INIT, SOCKET_QUERY_INIT, SOCKET_QUERY_INIT },
    { SOCKET_QUERY_INIT, SOCKET_QUERY_INIT, SOCKET_QUERY_INIT, SOCKET_QUERY_INIT },
};
static _Atomic unsigned udp_next[2];
#undef SOCKET_QUERY_INIT

static struct socket_query *lock_socket_query(int udp, int family) {
    struct socket_query *slot = &tcp_queries[family];
    if (udp) {
        unsigned first = atomic_fetch_add_explicit(&udp_next[family], 1, memory_order_relaxed)
            % UDP_QUERIES_PER_FAMILY;
        for (unsigned offset = 0; offset < UDP_QUERIES_PER_FAMILY; offset++) {
            slot = &udp_queries[family][(first + offset) % UDP_QUERIES_PER_FAMILY];
            if (!pthread_mutex_trylock(&slot->lock)) return slot;
        }
        slot = &udp_queries[family][first];
    }
    pthread_mutex_lock(&slot->lock);
    return slot;
}

int asterisk_socket_owner(int udp, const unsigned char *source, uint16_t source_port,
    const unsigned char *destination, uint16_t destination_port, uint32_t *uid) {
    struct socket_query *slot = lock_socket_query(udp, !flow_owner_is_v4(source));
    uint32_t inode;
    int result = flow_owner_lookup(&slot->query, udp, source, source_port,
        destination, destination_port, uid, &inode);
    pthread_mutex_unlock(&slot->lock);
    return result;
}
