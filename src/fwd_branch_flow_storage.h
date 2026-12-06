#ifndef FWD_BRANCH_FLOW_STORAGE_H
#define FWD_BRANCH_FLOW_STORAGE_H

#include <assert.h>
#include <stdint.h>

#include <rte_bitmap.h>
#include <rte_bitops.h>
#include <rte_common.h>
#include <rte_config.h>
#include <rte_prefetch.h>

#include "fwd_flow.h"
#include "fwd_local_ring.h"

constexpr uint32_t FWD_BRANCH_FLOW_STORAGE_CACHE_CAPACITY = 4;

static_assert((FWD_BRANCH_FLOW_STORAGE_CACHE_CAPACITY & (FWD_BRANCH_FLOW_STORAGE_CACHE_CAPACITY - 1)) == 0);

struct fwd_branch_flow_storage {
	struct fwd_flow* flows;
	uint8_t* changed_flow_map_memory;
	struct rte_bitmap* changed_flow_map;
	struct fwd_local_ring* cache;
	uint32_t capacity;
};

__rte_cold struct fwd_branch_flow_storage* fwd_branch_flow_storage_create(uint32_t capacity, int32_t socket_id);
__rte_cold void fwd_branch_flow_storage_free(struct fwd_branch_flow_storage* branch_flow_storage);

static __rte_always_inline struct fwd_flow* fwd_branch_flow_storage_get(
	const struct fwd_branch_flow_storage* branch_flow_storage, uint32_t position) {
	assert(branch_flow_storage != nullptr);
	assert(position < branch_flow_storage->capacity);

	return &branch_flow_storage->flows[position];
}

static __rte_always_inline void fwd_branch_flow_storage_mark_changed(
	struct fwd_branch_flow_storage* branch_flow_storage, uint32_t position) {
	assert(branch_flow_storage != nullptr);
	assert(position < branch_flow_storage->capacity);

	rte_bitmap_set(branch_flow_storage->changed_flow_map, position);
}

static __rte_always_inline void fwd_branch_flow_storage_clear_changed(
	struct fwd_branch_flow_storage* branch_flow_storage, uint32_t position) {
	assert(branch_flow_storage != nullptr);
	assert(position < branch_flow_storage->capacity);

	rte_bitmap_clear(branch_flow_storage->changed_flow_map, position);
}

static __rte_always_inline void fwd_branch_flow_storage_clear_all_changed(
	struct fwd_branch_flow_storage* branch_flow_storage) {
	assert(branch_flow_storage != nullptr);

	rte_bitmap_reset(branch_flow_storage->changed_flow_map);
}

static __rte_always_inline void fwd_branch_flow_storage_execute_for_changed(
	struct fwd_branch_flow_storage* branch_flow_storage, 
	void (*callback)(const struct fwd_flow*, const void*), 
	const void* callback_argument) {
	assert(branch_flow_storage != nullptr);
	assert(callback != nullptr);

	uint32_t position = 0;
	uint64_t bucket = 0;
	if (!rte_bitmap_scan(branch_flow_storage->changed_flow_map, &position, &bucket))
		return;

	constexpr uint32_t cache_refill_threshold = FWD_BRANCH_FLOW_STORAGE_CACHE_CAPACITY / 2;
	fwd_local_ring_clear(branch_flow_storage->cache);
	uint32_t cache_size = fwd_local_ring_size(branch_flow_storage->cache);
	uint32_t start_position = position;
	void* flow;
	do {
		while (bucket != 0) {
			for (; bucket != 0 && cache_size < FWD_BRANCH_FLOW_STORAGE_CACHE_CAPACITY; bucket &= bucket - 1) {
				uint32_t flow_position = position + rte_bsf64(bucket);
				assert(flow_position < branch_flow_storage->capacity);
				flow = &branch_flow_storage->flows[flow_position];
				rte_prefetch0(flow);
				rte_prefetch0((const uint8_t*)flow + RTE_CACHE_LINE_SIZE);
				fwd_local_ring_enqueue(branch_flow_storage->cache, flow);
				++cache_size;
			}

			while (cache_size > cache_refill_threshold) {
				fwd_local_ring_dequeue(branch_flow_storage->cache, &flow);
				callback((const struct fwd_flow*)flow, callback_argument);
				--cache_size;
			}
		}

		if (unlikely(!rte_bitmap_scan(branch_flow_storage->changed_flow_map, &position, &bucket)))
			break;
	} while (position != start_position);

	while (fwd_local_ring_dequeue(branch_flow_storage->cache, &flow))
		callback((const struct fwd_flow*)flow, callback_argument);
}

#endif /* FWD_BRANCH_FLOW_STORAGE_H */