#ifndef SHARED_UMEM_H
#define SHARED_UMEM_H 1

#include <stddef.h>
#include <stdint.h>
#include <xdp/xsk.h>

struct xsk_shared_umem {
    struct xsk_ring_prod fill;
    struct xsk_ring_cons comp;
    struct xsk_umem* umem;
    void* buffer;
    size_t buffer_size;
    uint64_t* tx_free;
    uint32_t tx_free_top;
    uint32_t queue_length;
    uint32_t ref_count;
    uint32_t used_slots;
    unsigned char lock;
};

struct xsk_shared_umem* shared_umem_find_or_create(uint32_t ifindex, uint32_t queue, uint32_t queue_length);

int shared_umem_alloc_slot(struct xsk_shared_umem* su);

void shared_umem_free_slot(struct xsk_shared_umem* su, uint32_t ifindex, uint32_t queue, int slot);

static inline void su_lock(struct xsk_shared_umem* su)
{
    while (__atomic_test_and_set(&su->lock, __ATOMIC_ACQUIRE)) {
        __builtin_ia32_pause();
    }
}

static inline void su_unlock(struct xsk_shared_umem* su)
{
    __atomic_clear(&su->lock, __ATOMIC_RELEASE);
}

#endif
