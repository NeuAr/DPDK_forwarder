#include <assert.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>

#include <rte_branch_prediction.h>
#include <rte_common.h>
#include <rte_config.h>
#include <rte_errno.h>
#include <rte_hash.h>
#include <rte_hash_crc.h>
#include <rte_malloc.h>

#include "fwd_5tuple.h"
#include "fwd_branch_flow_storage.h"
#include "fwd_errno.h"
#include "fwd_flow.h"
#include "fwd_flow_storage.h"
#include "fwd_timestamp_storage.h"

__rte_cold struct fwd_flow_storage* fwd_flow_storage_create(
	uint32_t ipv4_capacity, 
	uint32_t ipv6_capacity, 
	uint64_t timestamp_base, 
	bool full_capacity, 
	int32_t socket_id, 
	unsigned int number) {
	if (unlikely(ipv4_capacity == 0)) {
		rte_errno = FWD_ERROR_CAPACITY_IS_INCORRECT;
		return nullptr;
	}

	if (unlikely(ipv6_capacity == 0)) {
		rte_errno = FWD_ERROR_CAPACITY_IS_INCORRECT;
		return nullptr;
	}

	char name[28];
	snprintf(name, sizeof(name), "flow_storage_%u", number);
	struct fwd_flow_storage* flow_storage = rte_zmalloc_socket(
		name, sizeof(struct fwd_flow_storage), RTE_CACHE_LINE_SIZE, socket_id);
	if (unlikely(flow_storage == nullptr)) {
		rte_errno = FWD_ERROR_MEMORY_ALLOCATION;
		return nullptr;
	}

	if (full_capacity)
		snprintf(name, sizeof(name), "fs_fidx_4_%u", number);
	else
		snprintf(name, sizeof(name), "fs_ipv4_flow_idx_%u", number);

	struct rte_hash_parameters flow_index_parameters = {
		.name = name,
		.entries = ipv4_capacity,
		.key_len = sizeof(union fwd_ipv4_5tuple),
		.hash_func = rte_hash_crc,
		.hash_func_init_val = 0,
		.socket_id = socket_id,
		.extra_flag = full_capacity ? RTE_HASH_EXTRA_FLAGS_EXT_TABLE : 0
	};

	flow_storage->ipv4_flow_index = rte_hash_create(&flow_index_parameters);
	if (unlikely(flow_storage->ipv4_flow_index == nullptr)) {
		FWD_SAFE_RTE_ERRNO(fwd_flow_storage_free(flow_storage));
		return nullptr;
	}

	if (full_capacity)
		snprintf(name, sizeof(name), "fs_fidx_6_%u", number);
	else
		snprintf(name, sizeof(name), "fs_ipv6_flow_idx_%u", number);

	flow_index_parameters.name = name;
	flow_index_parameters.entries = ipv6_capacity;
	flow_index_parameters.key_len = sizeof(union fwd_ipv6_5tuple);
	flow_storage->ipv6_flow_index = rte_hash_create(&flow_index_parameters);
	if (unlikely(flow_storage->ipv6_flow_index == nullptr)) {
		FWD_SAFE_RTE_ERRNO(fwd_flow_storage_free(flow_storage));
		return nullptr;
	}

	int32_t ipv4_flow_index_maximum_position = rte_hash_max_key_id(flow_storage->ipv4_flow_index);
	int32_t ipv6_flow_index_maximum_position = rte_hash_max_key_id(flow_storage->ipv6_flow_index);
	if (unlikely(ipv4_flow_index_maximum_position < 0 || ipv6_flow_index_maximum_position < 0)) {
		fwd_flow_storage_free(flow_storage);
		rte_errno = FWD_ERROR_INITIALIZATION_FLOW_INDEX;
		return nullptr;
	}

	flow_storage->ipv4_flow_timestamp_storage = fwd_timestamp_storage_create(
		ipv4_flow_index_maximum_position + 1, timestamp_base, socket_id);
	if (unlikely(flow_storage->ipv4_flow_timestamp_storage == nullptr)) {
		FWD_SAFE_RTE_ERRNO(fwd_flow_storage_free(flow_storage));
		return nullptr;
	}

	flow_storage->ipv6_flow_timestamp_storage = fwd_timestamp_storage_create(
		ipv6_flow_index_maximum_position + 1, timestamp_base, socket_id);
	if (unlikely(flow_storage->ipv6_flow_timestamp_storage == nullptr)) {
		FWD_SAFE_RTE_ERRNO(fwd_flow_storage_free(flow_storage));
		return nullptr;
	}

	flow_storage->ipv6_flow_position_offset = ipv4_flow_index_maximum_position + 1;
	uint32_t total_capacity = flow_storage->ipv6_flow_position_offset + ipv6_flow_index_maximum_position + 1;
	flow_storage->readonly_branch_flow_storage = fwd_branch_flow_storage_create(total_capacity, socket_id);
	if (unlikely(flow_storage->readonly_branch_flow_storage == nullptr)) {
		FWD_SAFE_RTE_ERRNO(fwd_flow_storage_free(flow_storage));
		return nullptr;
	}

	flow_storage->modifiable_branch_flow_storage = fwd_branch_flow_storage_create(total_capacity, socket_id);
	if (unlikely(flow_storage->modifiable_branch_flow_storage == nullptr)) {
		FWD_SAFE_RTE_ERRNO(fwd_flow_storage_free(flow_storage));
		return nullptr;
	}

	atomic_init(&flow_storage->read_version, FWD_FLOW_STORAGE_FLOW_INIT_VERSION + 1);
	atomic_init(&flow_storage->modify_version, FWD_FLOW_STORAGE_FLOW_INIT_VERSION + 1);
	return flow_storage;
}

__rte_cold void fwd_flow_storage_free(struct fwd_flow_storage* flow_storage) {
	if (flow_storage == nullptr)
		return;

	if (flow_storage->ipv4_flow_index != nullptr)
		rte_hash_free(flow_storage->ipv4_flow_index);

	if (flow_storage->ipv6_flow_index != nullptr)
		rte_hash_free(flow_storage->ipv6_flow_index);

	if (flow_storage->ipv4_flow_timestamp_storage != nullptr)
		fwd_timestamp_storage_free(flow_storage->ipv4_flow_timestamp_storage);

	if (flow_storage->ipv6_flow_timestamp_storage != nullptr)
		fwd_timestamp_storage_free(flow_storage->ipv6_flow_timestamp_storage);

	if (flow_storage->readonly_branch_flow_storage != nullptr)
		fwd_branch_flow_storage_free(flow_storage->readonly_branch_flow_storage);

	if (flow_storage->modifiable_branch_flow_storage != nullptr)
		fwd_branch_flow_storage_free(flow_storage->modifiable_branch_flow_storage);

	rte_free(flow_storage);
}

bool fwd_flow_storage_execute_for_changed(
	struct fwd_flow_storage* flow_storage, 
	void (*callback)(const struct fwd_flow*, const void*), 
	const void* callback_argument) {
	assert(flow_storage != nullptr);
	assert(callback != nullptr);

	if (!fwd_flow_storage_reading_allowed(flow_storage))
		return false;

	fwd_branch_flow_storage_execute_for_changed(
		flow_storage->readonly_branch_flow_storage, callback, callback_argument);
	return true;
}