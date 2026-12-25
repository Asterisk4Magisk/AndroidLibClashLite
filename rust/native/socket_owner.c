// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: LGPL-3.0

#include "../../go/native/flowmeta/owner_diag.h"
#include <linux/rtnetlink.h>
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

// Called with the address snapshot lock held. A denied subscription or
// receive error forces a fresh lookup. No socket owner is cached.
int asterisk_addresses_changed(void) {
    static int fd = -2;
    if (fd == -2) {
        fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE);
        struct sockaddr_nl address = {
            .nl_family = AF_NETLINK,
            .nl_groups = RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR,
        };
        if (fd >= 0 && bind(fd, (void *)&address, sizeof(address))) {
            close(fd);
            fd = -1;
        }
        return 1;
    }
    if (fd < 0) return 1;
    char event;
    return recv(fd, &event, sizeof(event), 0) >= 0 || errno != EAGAIN;
}

enum { QUERIES_PER_FAMILY = 4 };

struct socket_query {
    pthread_mutex_t lock;
    struct flow_owner_query query;
};

#define SOCKET_QUERY_INIT { .lock = PTHREAD_MUTEX_INITIALIZER }
#define SOCKET_QUERY_ROW { SOCKET_QUERY_INIT, SOCKET_QUERY_INIT, SOCKET_QUERY_INIT, SOCKET_QUERY_INIT }
static struct socket_query queries[2][2][QUERIES_PER_FAMILY] = {
    { SOCKET_QUERY_ROW, SOCKET_QUERY_ROW },
    { SOCKET_QUERY_ROW, SOCKET_QUERY_ROW },
};
static _Atomic unsigned next_query[2][2];
#undef SOCKET_QUERY_ROW
#undef SOCKET_QUERY_INIT

static struct socket_query *lock_socket_query(int udp, int family) {
    struct socket_query *slots = queries[udp][family];
    // Open additional TCP descriptors only when a lookup is in flight.
    if (!udp && !pthread_mutex_trylock(&slots[0].lock)) return &slots[0];
    unsigned first = atomic_fetch_add_explicit(&next_query[udp][family], 1, memory_order_relaxed)
        % QUERIES_PER_FAMILY;
    for (unsigned offset = 0; offset < QUERIES_PER_FAMILY; offset++) {
        struct socket_query *slot = &slots[(first + offset) % QUERIES_PER_FAMILY];
        if (!pthread_mutex_trylock(&slot->lock)) return slot;
    }
    pthread_mutex_lock(&slots[first].lock);
    return &slots[first];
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
