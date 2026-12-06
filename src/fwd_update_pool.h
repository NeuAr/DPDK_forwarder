#ifndef FWD_UPDATE_POOL_H
#define FWD_UPDATE_POOL_H

#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <rte_branch_prediction.h>
#include <rte_common.h>
#include <rte_prefetch.h>

#include "fwd_flow.h"
#include "fwd_update_bus.h"

struct fwd_update_pool {
	struct fwd_update_bus* update_bus;
	struct fwd_update** updates;
	uint32_t capacity;
	uint32_t size;
	uint32_t head;
	uint32_t filled;
	uint32_t refill_threshold;
};

bool fwd_update_pool_init(
	struct fwd_update_pool* update_pool, 
	struct fwd_update_bus* update_bus, 
	struct fwd_update** update_buffer, 
	uint32_t capacity, 
	uint32_t refill_threshold);

static __rte_always_inline uint32_t fwd_update_pool_get_filled(const struct fwd_update_pool* update_pool) {
	assert(update_pool != nullptr);

	return update_pool->filled;
}

static __rte_always_inline bool fwd_update_pool_acquire(
	struct fwd_update_pool* update_pool, struct fwd_update** update) {
	assert(update_pool != nullptr);
	assert(update != nullptr);

	uint32_t free_position = update_pool->head + update_pool->filled;
	if (unlikely(free_position == update_pool->size))
		return false;

	*update = update_pool->updates[free_position];
	++update_pool->filled;
	return true;
}

static __rte_always_inline bool fwd_update_pool_get(
	const struct fwd_update_pool* update_pool, uint32_t position, struct fwd_update** update) {
	assert(update_pool != nullptr);
	assert(update != nullptr);

	if (unlikely(position >= update_pool->filled))
		return false;

	position += update_pool->head;
	*update = update_pool->updates[position];
	return true;
}

static __rte_always_inline void fwd_update_pool_refill(struct fwd_update_pool* update_pool, bool forced) {
	assert(update_pool != nullptr);
	assert(update_pool->size >= update_pool->head);

	uint32_t available_size = update_pool->size - update_pool->head;
	if (available_size > update_pool->refill_threshold && !forced)
		return;

	if (update_pool->head > 0) {
		size_t available_memory_size = available_size * sizeof(struct fwd_update*);
		memmove(&update_pool->updates[0], &update_pool->updates[update_pool->head], available_memory_size);
		update_pool->head = 0;
		update_pool->size = available_size;
	}

	assert(update_pool->capacity >= update_pool->size);

	uint32_t refill_count = update_pool->capacity - update_pool->size;
	if (unlikely(refill_count == 0))
		return;

	refill_count = fwd_update_bus_dequeue_free(
		update_pool->update_bus, &update_pool->updates[update_pool->size], refill_count);
	update_pool->size += refill_count;
}

static __rte_always_inline uint32_t fwd_update_pool_flush_range(struct fwd_update_pool* update_pool, uint32_t count) {
	assert(update_pool != nullptr);

	if (unlikely(update_pool->filled == 0 || count == 0))
		return 0;

	if (unlikely(count > update_pool->filled))
		count = update_pool->filled;

	uint32_t flushed_count = fwd_update_bus_enqueue_completed(
		update_pool->update_bus, &update_pool->updates[update_pool->head], count);
	for (uint32_t current = 0; current < flushed_count; ++current)
		rte_cldemote(update_pool->updates[update_pool->head + current]);

	update_pool->filled -= flushed_count;
	update_pool->head += flushed_count;
	return flushed_count;
}

static __rte_always_inline uint32_t fwd_update_pool_flush(struct fwd_update_pool* update_pool) {
	assert(update_pool != nullptr);

	return fwd_update_pool_flush_range(update_pool, update_pool->filled);
}

static __rte_always_inline void fwd_update_pool_clear(struct fwd_update_pool* update_pool) {
	assert(update_pool != nullptr);

	update_pool->filled = 0;
}

static __rte_always_inline void fwd_update_pool_prefetch(const struct fwd_update_pool* update_pool, uint32_t offset) {
	assert(update_pool != nullptr);

	uint32_t position = update_pool->head + update_pool->filled + offset;
	if (position < update_pool->size)
		rte_prefetch0_write(update_pool->updates[position]);
}

static __rte_always_inline void fwd_update_pool_prefetch_range(
	const struct fwd_update_pool* update_pool, uint32_t offset, uint32_t count) {
	assert(update_pool != nullptr);

	if (unlikely(count == 0))
		return;

	uint32_t free_position = update_pool->head + update_pool->filled;
	assert(update_pool->size >= free_position);

	uint32_t free_size = update_pool->size - free_position;
	uint32_t end_offset = RTE_MIN(offset + count, free_size);
	while (offset < end_offset) {
		uint32_t position = free_position + offset;
		rte_prefetch0_write(update_pool->updates[position]);
		++offset;
	}
}

static __rte_always_inline void fwd_update_pool_prefetch_filled(const struct fwd_update_pool* update_pool) {
	assert(update_pool != nullptr);

	for (uint32_t current = 0; current < update_pool->filled; ++current) {
		uint32_t position = update_pool->head + current;
		rte_prefetch0_write(update_pool->updates[position]);
	}
}

#endif /* FWD_UPDATE_POOL_H */