#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "shared_umem.h"
#include "uint_map.h"
#include "../common/xdp_filter_abi.h"

static uint_map<xsk_shared_umem*> ifq_to_umem = {};

static uint32_t umem_key(uint32_t ifindex, uint32_t queue)
{
    return ifindex * XDP_FILTER_MAX_QUEUE_IDS + queue;
}

static void destroy_shared_umem(struct xsk_shared_umem* su)
{
    if (su->umem != NULL) {
        xsk_umem__delete(su->umem);
    }

    if (su->buffer != NULL) {
        munmap(su->buffer, su->buffer_size);
    }

    free(su->tx_free);
    free(su);
}

static struct xsk_shared_umem* create_shared_umem(uint32_t queue_length)
{
    struct xsk_shared_umem* su = (struct xsk_shared_umem*)calloc(1, sizeof(*su));
    if (su == NULL) {
        return NULL;
    }

    su->queue_length = queue_length;
    su->tx_free = (uint64_t*)malloc(queue_length * sizeof(uint64_t));
    su->buffer_size = (size_t)XSK_UMEM__DEFAULT_FRAME_SIZE * queue_length * 2;
    su->buffer = mmap(NULL, su->buffer_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (su->tx_free == NULL || su->buffer == MAP_FAILED) {
        su->buffer = NULL;
        destroy_shared_umem(su);
        return NULL;
    }

    const struct xsk_umem_config ucfg = { .fill_size = queue_length, .comp_size = queue_length, .frame_size = XSK_UMEM__DEFAULT_FRAME_SIZE };
    if (xsk_umem__create(&su->umem, su->buffer, su->buffer_size, &su->fill, &su->comp, &ucfg) != 0) {
        fprintf(stderr, "Failed to create umem\n");
        destroy_shared_umem(su);
        return NULL;
    }

    // TX frames are first half of umem
    for (uint32_t i = 0; i < queue_length; i += 1) {
        su->tx_free[i] = (uint64_t)XSK_UMEM__DEFAULT_FRAME_SIZE * i;
    }
    su->tx_free_top = queue_length;

    // fill ring is second half of umem
    uint32_t idx = 0;
    uint32_t cnt = xsk_ring_prod__reserve(&su->fill, queue_length, &idx);
    assert(cnt == queue_length);
    uint64_t reladdr = (uint64_t)XSK_UMEM__DEFAULT_FRAME_SIZE * queue_length;
    for (uint32_t i = 0; i < cnt; i += 1) {
        *xsk_ring_prod__fill_addr(&su->fill, idx + i) = reladdr;
        reladdr += XSK_UMEM__DEFAULT_FRAME_SIZE;
    }
    xsk_ring_prod__submit(&su->fill, cnt);

    return su;
}

struct xsk_shared_umem* shared_umem_find_or_create(uint32_t ifindex, uint32_t queue, uint32_t queue_length)
{
    struct xsk_shared_umem** entry = map_find(&ifq_to_umem, umem_key(ifindex, queue));

    if (entry != NULL) {
        struct xsk_shared_umem* su = *entry;
        if (queue_length != su->queue_length) {
            fprintf(stderr, "queue_length must match the first socket on this queue (%u)\n", su->queue_length);
            errno = EINVAL;
            return NULL;
        }
        return su;
    }

    struct xsk_shared_umem* su = create_shared_umem(queue_length);
    if (su != NULL) {
        map_insert_or_assign(&ifq_to_umem, umem_key(ifindex, queue), &su);
    }
    return su;
}

int shared_umem_alloc_slot(struct xsk_shared_umem* su)
{
    if (su->used_slots == (1u << XDP_FILTER_MAX_SOCKS_PER_QUEUE) - 1) {
        errno = ENOSPC;
        return -1;
    }

    int slot = 0;
    while (su->used_slots & (1u << slot)) {
        slot += 1;
    }

    su->used_slots |= 1u << slot;
    su->ref_count += 1;

    return slot;
}

void shared_umem_free_slot(struct xsk_shared_umem* su, uint32_t ifindex, uint32_t queue, int slot)
{
    su->used_slots &= ~(1u << slot);
    su->ref_count -= 1;

    if (su->ref_count == 0) {
        map_erase(&ifq_to_umem, umem_key(ifindex, queue));
        destroy_shared_umem(su);
    }
}
