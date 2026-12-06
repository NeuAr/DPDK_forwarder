#include <assert.h>
#include <stdint.h>

#include <rte_bitmap.h>
#include <rte_branch_prediction.h>
#include <rte_common.h>
#include <rte_config.h>
#include <rte_errno.h>
#include <rte_malloc.h>

#include "fwd_branch_flow_storage.h"
#include "fwd_errno.h"
#include "fwd_flow.h"
#include "fwd_local_ring.h"

__rte_cold struct fwd_branch_flow_storage* fwd_branch_flow_storage_create(uint32_t capacity, int32_t socket_id) {
	if (unlikely(capacity == 0)) {
		rte_errno = FWD_ERROR_CAPACITY_IS_INCORRECT;
		return nullptr;
	}

	uint32_t changed_flow_map_memory_size = rte_bitmap_get_memory_footprint(capacity);
	if (unlikely(changed_flow_map_memory_size == 0)) {
		rte_errno = FWD_ERROR_CAPACITY_IS_INCORRECT;
		return nullptr;
	}

	struct fwd_branch_flow_storage* branch_flow_storage = rte_zmalloc_socket(
		"branch_flow_storage", sizeof(struct fwd_branch_flow_storage), RTE_CACHE_LINE_SIZE, socket_id);
	if (unlikely(branch_flow_storage == nullptr)) {
		rte_errno = FWD_ERROR_MEMORY_ALLOCATION;
		return nullptr;
	}

	branch_flow_storage->flows = rte_zmalloc_socket(
		"bfs_flows", capacity * sizeof(struct fwd_flow), RTE_CACHE_LINE_SIZE, socket_id);
	branch_flow_storage->changed_flow_map_memory = rte_zmalloc_socket(
		"bfs_changed_flow_map_memory", changed_flow_map_memory_size, RTE_CACHE_LINE_SIZE, socket_id);
	if (unlikely(branch_flow_storage->flows == nullptr || branch_flow_storage->changed_flow_map_memory == nullptr)) {
		fwd_branch_flow_storage_free(branch_flow_storage);
		rte_errno = FWD_ERROR_MEMORY_ALLOCATION;
		return nullptr;
	}

	branch_flow_storage->changed_flow_map = rte_bitmap_init(
		capacity, branch_flow_storage->changed_flow_map_memory, changed_flow_map_memory_size);
	if (unlikely(branch_flow_storage->changed_flow_map == nullptr)) {
		fwd_branch_flow_storage_free(branch_flow_storage);
		rte_errno = FWD_ERROR_INITIALIZATION_BITMAP;
		return nullptr;
	}

	branch_flow_storage->cache = fwd_local_ring_create(FWD_BRANCH_FLOW_STORAGE_CACHE_CAPACITY, socket_id);
	if (unlikely(branch_flow_storage->cache == nullptr)) {
		FWD_SAFE_RTE_ERRNO(fwd_branch_flow_storage_free(branch_flow_storage));
		return nullptr;
	}

	branch_flow_storage->capacity = capacity;
	return branch_flow_storage;
}

__rte_cold void fwd_branch_flow_storage_free(struct fwd_branch_flow_storage* branch_flow_storage) {
	if (branch_flow_storage == nullptr)
		return;
	
	if (branch_flow_storage->cache != nullptr)
		fwd_local_ring_free(branch_flow_storage->cache);

	if (branch_flow_storage->changed_flow_map != nullptr)
		rte_bitmap_free(branch_flow_storage->changed_flow_map);

	if (branch_flow_storage->changed_flow_map_memory != nullptr)
		rte_free(branch_flow_storage->changed_flow_map_memory);

	if (branch_flow_storage->flows != nullptr)
		rte_free(branch_flow_storage->flows);

	rte_free(branch_flow_storage);
}