#include <stddef.h>
#include <stdint.h>

#include <rte_branch_prediction.h>
#include <rte_common.h>
#include <rte_config.h>
#include <rte_errno.h>
#include <rte_malloc.h>

#include "fwd_errno.h"
#include "fwd_timestamp_storage.h"

__rte_cold struct fwd_timestamp_storage* fwd_timestamp_storage_create(
	uint32_t capacity, uint64_t timestamp_base, int32_t socket_id) {
	if (unlikely(capacity == 0)) {
		rte_errno = FWD_ERROR_CAPACITY_IS_INCORRECT;
		return nullptr;
	}

	uint64_t block_count = 
		((uint64_t)capacity + FWD_TIMESTAMP_STORAGE_BLOCK_SIZE - 1) >> FWD_TIMESTAMP_STORAGE_BLOCK_SHIFT;
	if (unlikely(block_count > (UINT32_MAX >> FWD_TIMESTAMP_STORAGE_BLOCK_SHIFT))) {
		rte_errno = FWD_ERROR_CAPACITY_IS_MORE_THAN_AVAILABLE;
		return nullptr;
	}

	uint32_t total_capacity = (uint32_t)block_count << FWD_TIMESTAMP_STORAGE_BLOCK_SHIFT;
	struct fwd_timestamp_storage* timestamp_storage = rte_malloc_socket(
		"timestamp_storage", sizeof(struct fwd_timestamp_storage), RTE_CACHE_LINE_SIZE, socket_id);
	if (unlikely(timestamp_storage == nullptr)) {
		rte_errno = FWD_ERROR_MEMORY_ALLOCATION;
		return nullptr;
	}

	timestamp_storage->timestamps = rte_malloc_socket(
		"ts_timestamps", total_capacity * sizeof(uint64_t), RTE_CACHE_LINE_SIZE, socket_id);
	timestamp_storage->block_minimum_timestamps = rte_malloc_socket(
		"ts_block_minimum_timestamps", block_count * sizeof(uint64_t), RTE_CACHE_LINE_SIZE, socket_id);
	timestamp_storage->block_minimum_positions = rte_malloc_socket(
		"ts_block_minimum_positions", block_count * sizeof(uint32_t), RTE_CACHE_LINE_SIZE, socket_id);
	if (unlikely(timestamp_storage->timestamps == nullptr || 
		timestamp_storage->block_minimum_timestamps == nullptr || 
		timestamp_storage->block_minimum_positions == nullptr)) {
		fwd_timestamp_storage_free(timestamp_storage);
		rte_errno = FWD_ERROR_MEMORY_ALLOCATION;
		return nullptr;
	}

	timestamp_storage->timestamp_base = timestamp_base;
	timestamp_storage->capacity = capacity;
	timestamp_storage->block_count = (uint32_t)block_count;
	for (uint32_t current = 0; current < total_capacity; ++current)
		timestamp_storage->timestamps[current] = FWD_EMPTY_TIMESTAMP;

	for (uint32_t current = 0; current < timestamp_storage->block_count; ++current) {
		timestamp_storage->block_minimum_timestamps[current] = FWD_EMPTY_TIMESTAMP;
		timestamp_storage->block_minimum_positions[current] = current << FWD_TIMESTAMP_STORAGE_BLOCK_SHIFT;
	}

	return timestamp_storage;
}

__rte_cold void fwd_timestamp_storage_free(struct fwd_timestamp_storage* timestamp_storage) {
	if (timestamp_storage == nullptr)
		return;

	if (timestamp_storage->timestamps != nullptr)
		rte_free(timestamp_storage->timestamps);

	if (timestamp_storage->block_minimum_timestamps != nullptr)
		rte_free(timestamp_storage->block_minimum_timestamps);

	if (timestamp_storage->block_minimum_positions != nullptr)
		rte_free(timestamp_storage->block_minimum_positions);

	rte_free(timestamp_storage);
}

__rte_noinline void __fwd_timestamp_storage_recalculate_block_minimum(
	struct fwd_timestamp_storage* timestamp_storage, uint32_t block_number) {
	assert(timestamp_storage != nullptr);
	assert(block_number < timestamp_storage->block_count);

	const uint64_t* block = timestamp_storage->timestamps + (block_number << FWD_TIMESTAMP_STORAGE_BLOCK_SHIFT);
	uint32_t block_minimum_position = __fwd_timestamp_storage_get_block_minimum_position(
		block, FWD_TIMESTAMP_STORAGE_BLOCK_SIZE);
	timestamp_storage->block_minimum_timestamps[block_number] = block[block_minimum_position];
	timestamp_storage->block_minimum_positions[block_number] = 
		(block_number << FWD_TIMESTAMP_STORAGE_BLOCK_SHIFT) + block_minimum_position;
}