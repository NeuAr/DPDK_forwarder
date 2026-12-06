#ifndef FWD_LOCAL_RING_H
#define FWD_LOCAL_RING_H

#include <assert.h>
#include <stdint.h>

#include <rte_branch_prediction.h>
#include <rte_common.h>

struct fwd_local_ring {
	uint32_t capacity;
	uint32_t mask;
	uint32_t head;
	uint32_t tail;
	void* data[];
};

struct fwd_local_ring* fwd_local_ring_create(uint32_t capacity, int32_t socket_id);
void fwd_local_ring_free(struct fwd_local_ring* local_ring);

static __rte_always_inline bool fwd_local_ring_empty(const struct fwd_local_ring* local_ring) {
	assert(local_ring != nullptr);

	return local_ring->head == local_ring->tail;
}

static __rte_always_inline bool fwd_local_ring_full(const struct fwd_local_ring* local_ring) {
	assert(local_ring != nullptr);

	return (local_ring->tail - local_ring->head) == local_ring->capacity;
}

static __rte_always_inline uint32_t fwd_local_ring_size(const struct fwd_local_ring* local_ring) {
	assert(local_ring != nullptr);

	return local_ring->tail - local_ring->head;
}

static __rte_always_inline bool fwd_local_ring_enqueue(struct fwd_local_ring* local_ring, void* item) {
	assert(local_ring != nullptr);

	if (unlikely(fwd_local_ring_full(local_ring)))
		return false;

	local_ring->data[local_ring->tail & local_ring->mask] = item;
	++local_ring->tail;
	return true;
}

static __rte_always_inline bool fwd_local_ring_dequeue(struct fwd_local_ring* local_ring, void** item) {
	assert(local_ring != nullptr);
	assert(item != nullptr);

	if (unlikely(fwd_local_ring_empty(local_ring)))
		return false;

	*item = local_ring->data[local_ring->head & local_ring->mask];
	++local_ring->head;
	return true;
}

static __rte_always_inline void fwd_local_ring_clear(struct fwd_local_ring* local_ring) {
	assert(local_ring != nullptr);

	local_ring->head = 0;
	local_ring->tail = 0;
}

#endif /* FWD_LOCAL_RING_H */