#ifndef FWD_FLOW_STORAGE_H
#define FWD_FLOW_STORAGE_H

#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdatomic.h>
#include <stdint.h>

#include <rte_bitops.h>
#include <rte_branch_prediction.h>
#include <rte_common.h>
#include <rte_config.h>
#include <rte_hash.h>
#include <rte_prefetch.h>

#include "fwd_branch_flow_storage.h"
#include "fwd_common.h"
#include "fwd_flow.h"
#include "fwd_timestamp_storage.h"

constexpr uint32_t FWD_FLOW_STORAGE_REMOVE_BATCH_SIZE = 128;
constexpr uint32_t FWD_FLOW_STORAGE_FULL_REMOVE_BATCH_SIZE = 4096;
constexpr uint32_t FWD_FLOW_STORAGE_SET_BATCH_SIZE = 16;
constexpr uint32_t FWD_FLOW_STORAGE_FLOW_EMPTY_VERSION = 0;
constexpr uint32_t FWD_FLOW_STORAGE_FLOW_INIT_VERSION = 1;
constexpr uint8_t FWD_FLOW_STORAGE_PREFETCH_OFFSET = 4;
constexpr uint32_t FWD_FLOW_STORAGE_CREATED_MASK_SIZE = sizeof(uint32_t) * CHAR_BIT;

static_assert(FWD_FLOW_STORAGE_SET_BATCH_SIZE <= FWD_FLOW_STORAGE_CREATED_MASK_SIZE);

struct fwd_flow_storage {
	struct rte_hash* ipv4_flow_index;
	struct rte_hash* ipv6_flow_index;
	struct fwd_timestamp_storage* ipv4_flow_timestamp_storage;
	struct fwd_timestamp_storage* ipv6_flow_timestamp_storage;
	struct fwd_branch_flow_storage* readonly_branch_flow_storage;
	struct fwd_branch_flow_storage* modifiable_branch_flow_storage;
	uint32_t ipv6_flow_position_offset;
	struct {
		_Atomic uint64_t read_version;
		_Atomic uint64_t modify_version;
	} __rte_cache_aligned;
};

struct fwd_flow_batch {
	uint32_t size;
	uint32_t offset;
	const struct fwd_update* updates[FWD_FLOW_STORAGE_SET_BATCH_SIZE];
	int32_t positions[FWD_FLOW_STORAGE_SET_BATCH_SIZE];
	uint32_t created_mask;
	const void* keys[FWD_FLOW_STORAGE_SET_BATCH_SIZE];
	hash_sig_t key_hashes[FWD_FLOW_STORAGE_SET_BATCH_SIZE];
};

struct fwd_flow_storage_ip_view {
	struct rte_hash* index;
	struct fwd_timestamp_storage* timestamp_storage;
	uint32_t position_offset;
};

__rte_cold struct fwd_flow_storage* fwd_flow_storage_create(
	uint32_t ipv4_capacity, 
	uint32_t ipv6_capacity, 
	uint64_t timestamp_base, 
	bool full_capacity, 
	int32_t socket_id, 
	unsigned int number);

__rte_cold void fwd_flow_storage_free(struct fwd_flow_storage* flow_storage);

bool fwd_flow_storage_execute_for_changed(
	struct fwd_flow_storage* flow_storage, 
	void (*callback)(const struct fwd_flow*, const void*), 
	const void* callback_argument);

static __rte_always_inline void __fwd_flow_storage_init_ip_view(
	struct fwd_flow_storage* flow_storage, 
	enum fwd_ip_version ip_version, 
	struct fwd_flow_storage_ip_view* flow_storage_ip_view) {
	assert(flow_storage != nullptr);
	assert(ip_version == FWD_IPV4 || ip_version == FWD_IPV6);
	assert(flow_storage_ip_view != nullptr);

	flow_storage_ip_view->index = flow_storage->ipv4_flow_index;
	flow_storage_ip_view->timestamp_storage = flow_storage->ipv4_flow_timestamp_storage;
	flow_storage_ip_view->position_offset = 0;
	if (ip_version == FWD_IPV6) {
		flow_storage_ip_view->index = flow_storage->ipv6_flow_index;
		flow_storage_ip_view->timestamp_storage = flow_storage->ipv6_flow_timestamp_storage;
		flow_storage_ip_view->position_offset = flow_storage->ipv6_flow_position_offset;
	}
}

static __rte_always_inline void __fwd_flow_storage_flow_batch_reset(struct fwd_flow_batch* flow_batch) {
	assert(flow_batch != nullptr);

	flow_batch->size = 0;
	flow_batch->created_mask = 0;
}

static __rte_always_inline void __fwd_flow_storage_init_flow(struct fwd_flow* flow, const struct fwd_update* update) {
	assert(flow != nullptr);
	assert(update != nullptr);
	assert(update->ip_version == FWD_IPV4 || update->ip_version == FWD_IPV6);

	flow->version = FWD_FLOW_STORAGE_FLOW_INIT_VERSION;
	flow->last_update = 0;
	flow->rx_count = 0;
	flow->rx_size = 0;
	flow->tx_count = 0;
	flow->tx_size = 0;
	flow->ip_version = update->ip_version;
	if (update->ip_version == FWD_IPV6)
		flow->ipv6_5tuple = update->ipv6_5tuple;
	else
		flow->ipv4_5tuple = update->ipv4_5tuple;
}

static __rte_always_inline void __fwd_flow_storage_init_flows(
	struct fwd_flow_storage* flow_storage, struct fwd_flow_batch* flow_batch) {
	assert(flow_storage != nullptr);
	assert(flow_batch != nullptr);

	if (flow_batch->size == 0)
		return;

	struct fwd_flow* flow = nullptr;
	for (uint32_t current = 0; current < flow_batch->size; ++current) {
		if (!(flow_batch->created_mask & RTE_BIT32(current)))
			continue;

		uint32_t flow_position = flow_batch->positions[current] + flow_batch->offset;
		flow = fwd_branch_flow_storage_get(flow_storage->modifiable_branch_flow_storage, flow_position);
		assert(flow != nullptr);

		if (flow->version == FWD_FLOW_STORAGE_FLOW_INIT_VERSION)
			continue;

		__fwd_flow_storage_init_flow(flow, flow_batch->updates[current]);
	}
}

static inline void __fwd_flow_storage_acquire_positions(
	struct fwd_flow_storage* flow_storage, 
	struct fwd_flow_batch* flow_batch, 
	struct rte_hash* flow_index, 
	struct fwd_timestamp_storage* flow_timestamp_storage) {
	assert(flow_storage != nullptr);
	assert(flow_batch != nullptr);
	assert(flow_index != nullptr);
	assert(flow_timestamp_storage != nullptr);

	if (flow_batch->size == 0)
		return;

	int search_result = rte_hash_lookup_with_hash_bulk(
		flow_index, flow_batch->keys, flow_batch->key_hashes, flow_batch->size, flow_batch->positions);
	struct fwd_flow* flow = nullptr;
	for (uint32_t current = 0; current < flow_batch->size; ++current) {
		if (unlikely(search_result < 0)) {
			flow_batch->positions[current] = -1;
			continue;
		}

		int32_t position = flow_batch->positions[current];
		if (position == -ENOENT) {
			position = rte_hash_add_key_with_hash(
				flow_index, flow_batch->keys[current], flow_batch->key_hashes[current]);
			if (unlikely(position < 0))
				continue;

			flow_batch->positions[current] = position;
			flow_batch->created_mask |= RTE_BIT32(current);
			uint32_t flow_position = position + flow_batch->offset;
			flow = fwd_branch_flow_storage_get(flow_storage->modifiable_branch_flow_storage, flow_position);
			rte_prefetch0_write(flow);
			rte_prefetch0_write((const uint8_t*)flow + RTE_CACHE_LINE_SIZE);
		}
		else if (unlikely(position < 0))
			continue;
		else {
			uint32_t flow_position = position + flow_batch->offset;
			flow = fwd_branch_flow_storage_get(flow_storage->modifiable_branch_flow_storage, flow_position);
			rte_prefetch0_write(flow);
		}

		fwd_timestamp_storage_set(flow_timestamp_storage, position, flow_batch->updates[current]->timestamp);
	}
}

static __rte_always_inline void __fwd_flow_storage_prefetch_flow(
	struct fwd_flow_storage* flow_storage, 
	struct fwd_flow_batch* flow_batch, 
	uint32_t position, 
	uint64_t modify_version) {
	assert(flow_storage != nullptr);
	assert(flow_batch != nullptr);
	assert(position < flow_batch->size);

	if (unlikely(flow_batch->positions[position] < 0))
		return;
	
	uint32_t flow_position = flow_batch->positions[position] + flow_batch->offset;
	struct fwd_flow* flow = fwd_branch_flow_storage_get(flow_storage->modifiable_branch_flow_storage, flow_position);
	assert(flow != nullptr);

	if (flow->version != modify_version && flow->version != FWD_FLOW_STORAGE_FLOW_INIT_VERSION) {
		rte_prefetch1_write((const uint8_t*)flow + RTE_CACHE_LINE_SIZE);
		flow = fwd_branch_flow_storage_get(flow_storage->readonly_branch_flow_storage, flow_position);
		assert(flow != nullptr);

		rte_prefetch0(flow);
		rte_prefetch1((const uint8_t*)flow + RTE_CACHE_LINE_SIZE);
	}
}

static inline uint32_t __fwd_flow_storage_update_flows(
	struct fwd_flow_storage* flow_storage, 
	struct fwd_flow_batch* flow_batch, 
	uint64_t modify_version, 
	uint64_t flow_idle_timeout) {
	assert(flow_storage != nullptr);
	assert(flow_batch != nullptr);

	if (flow_batch->size == 0)
		return 0;

	uint32_t prefetch_count = RTE_MIN((uint32_t)FWD_FLOW_STORAGE_PREFETCH_OFFSET, flow_batch->size);
	for (uint32_t current = 0; current < prefetch_count; ++current)
		__fwd_flow_storage_prefetch_flow(flow_storage, flow_batch, current, modify_version);

	struct fwd_flow* flow = nullptr;
	struct fwd_flow* readonly_flow = nullptr;
	uint32_t updated_flow_count = 0;
	for (uint32_t current = 0; current < flow_batch->size; ++current) {
		uint32_t prefetch_position = current + FWD_FLOW_STORAGE_PREFETCH_OFFSET;
		if (prefetch_position < flow_batch->size)
			__fwd_flow_storage_prefetch_flow(flow_storage, flow_batch, prefetch_position, modify_version);

		if (unlikely(flow_batch->positions[current] < 0))
			continue;

		++updated_flow_count;
		uint32_t position = flow_batch->positions[current] + flow_batch->offset;
		fwd_branch_flow_storage_mark_changed(flow_storage->modifiable_branch_flow_storage, position);
		flow = fwd_branch_flow_storage_get(flow_storage->modifiable_branch_flow_storage, position);
		assert(flow != nullptr);

		if (flow->version != modify_version && flow->version != FWD_FLOW_STORAGE_FLOW_INIT_VERSION) {
			readonly_flow = fwd_branch_flow_storage_get(flow_storage->readonly_branch_flow_storage, position);
			assert(readonly_flow != nullptr);

			if (readonly_flow->version > flow->version)
				*flow = *readonly_flow;
		}

		const struct fwd_update* update = flow_batch->updates[current];
		if (unlikely(update->timestamp - flow->last_update >= flow_idle_timeout)) {
			flow->rx_count = 0;
			flow->rx_size = 0;
			flow->tx_count = 0;
			flow->tx_size = 0;
		}

		flow->version = modify_version;
		flow->last_update = update->timestamp;
		if (update->type == FWD_UPDATE_RX || update->type == FWD_UPDATE_RX_TX) {
			++flow->rx_count;
			flow->rx_size += update->size;
		}

		if (update->type == FWD_UPDATE_TX || update->type == FWD_UPDATE_RX_TX) {
			++flow->tx_count;
			flow->tx_size += update->size;
		}
	}

	return updated_flow_count;
}

static __rte_always_inline uint32_t __fwd_flow_storage_modify_flows(
	struct fwd_flow_storage* flow_storage, 
	struct fwd_flow_batch* ipv4_flow_batch, 
	struct fwd_flow_batch* ipv6_flow_batch, 
	uint64_t modify_version, 
	uint64_t flow_idle_timeout) {
	assert(flow_storage != nullptr);
	assert(ipv4_flow_batch != nullptr);
	assert(ipv6_flow_batch != nullptr);

	__fwd_flow_storage_init_flows(flow_storage, ipv4_flow_batch);
	__fwd_flow_storage_init_flows(flow_storage, ipv6_flow_batch);
	uint32_t success_result_count = __fwd_flow_storage_update_flows(
		flow_storage, ipv4_flow_batch, modify_version, flow_idle_timeout);
	success_result_count += __fwd_flow_storage_update_flows(
		flow_storage, ipv6_flow_batch, modify_version, flow_idle_timeout);
	return success_result_count;
}

static __rte_always_inline bool fwd_flow_storage_branching_allowed(const struct fwd_flow_storage* flow_storage) {
	assert(flow_storage != nullptr);

	uint64_t read_version = atomic_load_explicit(&flow_storage->read_version, memory_order_acquire);
	uint64_t modify_version = atomic_load_explicit(&flow_storage->modify_version, memory_order_relaxed);
	return read_version == modify_version;
}

static __rte_always_inline bool fwd_flow_storage_reading_allowed(const struct fwd_flow_storage* flow_storage) {
	assert(flow_storage != nullptr);

	uint64_t read_version = atomic_load_explicit(&flow_storage->read_version, memory_order_relaxed);
	uint64_t modify_version = atomic_load_explicit(&flow_storage->modify_version, memory_order_acquire);
	return read_version != modify_version;
}

static __rte_always_inline bool fwd_flow_storage_create_branch(struct fwd_flow_storage* flow_storage) {
	assert(flow_storage != nullptr);

	uint64_t read_version = atomic_load_explicit(&flow_storage->read_version, memory_order_acquire);
	uint64_t modify_version = atomic_load_explicit(&flow_storage->modify_version, memory_order_relaxed);
	if (unlikely(read_version != modify_version))
		return false;

	struct fwd_branch_flow_storage* temporary_branch_flow_storage = flow_storage->readonly_branch_flow_storage;
	flow_storage->readonly_branch_flow_storage = flow_storage->modifiable_branch_flow_storage;
	flow_storage->modifiable_branch_flow_storage = temporary_branch_flow_storage;
	++modify_version;
	if (unlikely(modify_version == FWD_FLOW_STORAGE_FLOW_EMPTY_VERSION || 
		modify_version == FWD_FLOW_STORAGE_FLOW_INIT_VERSION))
		modify_version = FWD_FLOW_STORAGE_FLOW_INIT_VERSION + 1;

	atomic_store_explicit(&flow_storage->modify_version, modify_version, memory_order_release);
	return true;
}

static __rte_always_inline bool fwd_flow_storage_complete_branch(struct fwd_flow_storage* flow_storage) {
	assert(flow_storage != nullptr);

	uint64_t read_version = atomic_load_explicit(&flow_storage->read_version, memory_order_relaxed);
	uint64_t modify_version = atomic_load_explicit(&flow_storage->modify_version, memory_order_acquire);
	if (unlikely(read_version == modify_version))
		return false;

	fwd_branch_flow_storage_clear_all_changed(flow_storage->readonly_branch_flow_storage);
	read_version = modify_version;
	atomic_store_explicit(&flow_storage->read_version, read_version, memory_order_release);
	return true;
}

static __rte_always_inline bool fwd_flow_storage_set(
	struct fwd_flow_storage* flow_storage, const struct fwd_update* update, uint64_t flow_idle_timeout) {
	assert(flow_storage != nullptr);
	assert(update != nullptr);
	assert(update->ip_version == FWD_IPV4 || update->ip_version == FWD_IPV6);

	uint64_t modify_version = atomic_load_explicit(&flow_storage->modify_version, memory_order_relaxed);
	struct fwd_flow_storage_ip_view ip_view;
	__fwd_flow_storage_init_ip_view(flow_storage, update->ip_version, &ip_view);
	const void* flow_key = &update->ipv4_5tuple;
	if (update->ip_version == FWD_IPV6) 
		flow_key = &update->ipv6_5tuple;

	struct fwd_flow* flow = nullptr;
	struct fwd_flow* readonly_flow = nullptr;
	hash_sig_t flow_key_hash = rte_hash_hash(ip_view.index, flow_key);
	int32_t position = rte_hash_lookup_with_hash(ip_view.index, flow_key, flow_key_hash);
	if (position == -ENOENT) {
		position = rte_hash_add_key_with_hash(ip_view.index, flow_key, flow_key_hash);
		if (unlikely(position < 0))
			return false;

		flow = fwd_branch_flow_storage_get(
			flow_storage->modifiable_branch_flow_storage, position + ip_view.position_offset);
		__fwd_flow_storage_init_flow(flow, update);
	}
	else if (unlikely(position < 0))
		return false;
	else {
		uint32_t flow_position = position + ip_view.position_offset;
		flow = fwd_branch_flow_storage_get(flow_storage->modifiable_branch_flow_storage, flow_position);
		rte_prefetch0_write(flow);
		readonly_flow = fwd_branch_flow_storage_get(flow_storage->readonly_branch_flow_storage, flow_position);
		rte_prefetch0(readonly_flow);
	}

	assert(flow != nullptr);

	fwd_timestamp_storage_set(ip_view.timestamp_storage, position, update->timestamp);
	position += ip_view.position_offset;
	fwd_branch_flow_storage_mark_changed(flow_storage->modifiable_branch_flow_storage, position);
	if (flow->version != modify_version && flow->version != FWD_FLOW_STORAGE_FLOW_INIT_VERSION) {
		assert(readonly_flow != nullptr);

		if (readonly_flow->version > flow->version)
			*flow = *readonly_flow;
	}

	if (unlikely(update->timestamp - flow->last_update >= flow_idle_timeout)) {
		flow->rx_count = 0;
		flow->rx_size = 0;
		flow->tx_count = 0;
		flow->tx_size = 0;
	}

	flow->version = modify_version;
	flow->last_update = update->timestamp;
	if (update->type == FWD_UPDATE_RX || update->type == FWD_UPDATE_RX_TX) {
		++flow->rx_count;
		flow->rx_size += update->size;
	}

	if (update->type == FWD_UPDATE_TX || update->type == FWD_UPDATE_RX_TX) {
		++flow->tx_count;
		flow->tx_size += update->size;
	}

	return true;
}

static __rte_always_inline uint32_t fwd_flow_storage_set_batch(
	struct fwd_flow_storage* flow_storage, 
	struct fwd_update* const * updates, 
	uint32_t count, 
	uint64_t flow_idle_timeout, 
	bool* results) {
	assert(flow_storage != nullptr);
	assert(updates != nullptr);
	
	if (unlikely(count == 0))
		return 0;

	if (count == 1) {
		bool result = fwd_flow_storage_set(flow_storage, updates[0], flow_idle_timeout);
		if (results != nullptr)
			results[0] = result;

		return result;
	}

	uint64_t modify_version = atomic_load_explicit(&flow_storage->modify_version, memory_order_relaxed);
	uint32_t prefetch_count = RTE_MIN(FWD_FLOW_STORAGE_SET_BATCH_SIZE, count);
	for (uint32_t current = 0; current < prefetch_count; ++current)
		rte_prefetch0(updates[current]);
	
	uint32_t success_result_count = 0;
	uint32_t batch_number = 0;
	struct fwd_flow_batch ipv4_flow_batches[2];
	ipv4_flow_batches[0].offset = 0;
	ipv4_flow_batches[1].offset = 0;
	struct fwd_flow_batch ipv6_flow_batches[2];
	ipv6_flow_batches[0].offset = flow_storage->ipv6_flow_position_offset;
	ipv6_flow_batches[1].offset = flow_storage->ipv6_flow_position_offset;
	struct fwd_flow_batch* ipv4_flow_batch;
	struct fwd_flow_batch* ipv6_flow_batch;
	uint8_t prepare_position = 0;
	uint8_t update_position = 0;
	while ((batch_number * FWD_FLOW_STORAGE_SET_BATCH_SIZE) < count) {
		uint32_t batch_first_item_position = batch_number * FWD_FLOW_STORAGE_SET_BATCH_SIZE;
		uint32_t batch_size = RTE_MIN(count - batch_first_item_position, FWD_FLOW_STORAGE_SET_BATCH_SIZE);
		for (uint32_t current = 0; current < FWD_FLOW_STORAGE_SET_BATCH_SIZE; ++current) {
			uint32_t prefetch_position = batch_first_item_position + current + FWD_FLOW_STORAGE_SET_BATCH_SIZE;
			if (prefetch_position >= count)
				break;

			rte_prefetch0(updates[prefetch_position]);
		}

		ipv4_flow_batch = &ipv4_flow_batches[prepare_position];
		ipv6_flow_batch = &ipv6_flow_batches[prepare_position];
		prepare_position = (prepare_position + 1) % 2;
		__fwd_flow_storage_flow_batch_reset(ipv4_flow_batch);
		__fwd_flow_storage_flow_batch_reset(ipv6_flow_batch);
		for (uint32_t current = 0; current < batch_size; ++current) {
			const struct fwd_update* update = updates[batch_first_item_position + current];
			assert(update->ip_version == FWD_IPV4 || update->ip_version == FWD_IPV6);

			if (update->ip_version == FWD_IPV6) {
				ipv6_flow_batch->updates[ipv6_flow_batch->size] = update;
				ipv6_flow_batch->keys[ipv6_flow_batch->size] = &update->ipv6_5tuple;
				ipv6_flow_batch->key_hashes[ipv6_flow_batch->size] = rte_hash_hash(
					flow_storage->ipv6_flow_index, &update->ipv6_5tuple);
				++ipv6_flow_batch->size;
			}
			else {
				ipv4_flow_batch->updates[ipv4_flow_batch->size] = update;
				ipv4_flow_batch->keys[ipv4_flow_batch->size] = &update->ipv4_5tuple;
				ipv4_flow_batch->key_hashes[ipv4_flow_batch->size] = rte_hash_hash(
					flow_storage->ipv4_flow_index, &update->ipv4_5tuple);
				++ipv4_flow_batch->size;
			}
		}

		__fwd_flow_storage_acquire_positions(
			flow_storage, ipv4_flow_batch, flow_storage->ipv4_flow_index, flow_storage->ipv4_flow_timestamp_storage);
		__fwd_flow_storage_acquire_positions(
			flow_storage, ipv6_flow_batch, flow_storage->ipv6_flow_index, flow_storage->ipv6_flow_timestamp_storage);
		
		if (results != nullptr) {
			uint32_t ipv4_flow_count = 0;
			uint32_t ipv6_flow_count = 0;
			for (uint32_t current = 0; current < batch_size; ++current) {
				uint32_t position = batch_first_item_position + current;
				const struct fwd_update* update = updates[position];
				if (update->ip_version == FWD_IPV6) {
					results[position] = ipv6_flow_batch->positions[ipv6_flow_count] >= 0;
					++ipv6_flow_count;
				}
				else {
					results[position] = ipv4_flow_batch->positions[ipv4_flow_count] >= 0;
					++ipv4_flow_count;
				}
			}
		}

		if (likely(batch_number > 0)) {
			ipv4_flow_batch = &ipv4_flow_batches[update_position];
			ipv6_flow_batch = &ipv6_flow_batches[update_position];
			update_position = (update_position + 1) % 2;
			success_result_count += __fwd_flow_storage_modify_flows(
				flow_storage, ipv4_flow_batch, ipv6_flow_batch, modify_version, flow_idle_timeout);
		}
		
		++batch_number;
	}

	success_result_count += __fwd_flow_storage_modify_flows(
		flow_storage, 
		&ipv4_flow_batches[update_position], 
		&ipv6_flow_batches[update_position], 
		modify_version, 
		flow_idle_timeout);
	
	return success_result_count;
}

static __rte_always_inline void __fwd_flow_storage_remove_position(
	struct fwd_flow_storage* flow_storage, struct rte_hash* flow_index, uint32_t position, uint32_t position_offset) {
	assert(flow_storage != nullptr);
	assert(flow_index != nullptr);

	void* removed_key = nullptr;
	[[maybe_unused]] int32_t result = rte_hash_get_key_with_position(flow_index, position, &removed_key);
	assert(result == 0);
	assert(removed_key != nullptr);

	result = rte_hash_del_key(flow_index, removed_key);
	assert(result == (int32_t)position);

	fwd_branch_flow_storage_clear_changed(flow_storage->modifiable_branch_flow_storage, position + position_offset);
}

static __rte_always_inline bool fwd_flow_storage_remove_minimum(
	struct fwd_flow_storage* flow_storage, enum fwd_ip_version ip_version) {
	assert(flow_storage != nullptr);

	struct fwd_flow_storage_ip_view ip_view;
	__fwd_flow_storage_init_ip_view(flow_storage, ip_version, &ip_view);
	uint32_t removed_position;
	if (unlikely(!fwd_timestamp_storage_remove_minimum(ip_view.timestamp_storage, &removed_position)))
		return false;

	__fwd_flow_storage_remove_position(flow_storage, ip_view.index, removed_position, ip_view.position_offset);
	return true;
}

static __rte_always_inline uint32_t fwd_flow_storage_remove_expired(
	struct fwd_flow_storage* flow_storage, uint64_t expired_timestamp, enum fwd_ip_version ip_version) {
	assert(flow_storage != nullptr);

	struct fwd_flow_storage_ip_view ip_view;
	__fwd_flow_storage_init_ip_view(flow_storage, ip_version, &ip_view);
	uint32_t removed_positions[FWD_FLOW_STORAGE_REMOVE_BATCH_SIZE];
	uint32_t removed_count = fwd_timestamp_storage_remove_expired(
		ip_view.timestamp_storage, 
		expired_timestamp, 
		0, 
		FWD_FLOW_STORAGE_REMOVE_BATCH_SIZE, 
		removed_positions, 
		nullptr);

	for (uint32_t current = 0; current < removed_count; ++current)
		__fwd_flow_storage_remove_position(
			flow_storage, ip_view.index, removed_positions[current], ip_view.position_offset);

	return removed_count;
}

static __rte_always_inline uint32_t fwd_flow_storage_remove_all_expired(
	struct fwd_flow_storage* flow_storage, uint64_t expired_timestamp, enum fwd_ip_version ip_version) {
	assert(flow_storage != nullptr);

	struct fwd_flow_storage_ip_view ip_view;
	__fwd_flow_storage_init_ip_view(flow_storage, ip_version, &ip_view);
	uint32_t removed_positions[FWD_FLOW_STORAGE_FULL_REMOVE_BATCH_SIZE];
	uint32_t flow_timestamp_storage_capacity = fwd_timestamp_storage_get_capacity(ip_view.timestamp_storage);
	uint32_t position = 0;
	uint32_t total_removed_count = 0;
	while (position < flow_timestamp_storage_capacity) {
		uint32_t removed_count = fwd_timestamp_storage_remove_expired(
			ip_view.timestamp_storage, 
			expired_timestamp, 
			position, 
			FWD_FLOW_STORAGE_FULL_REMOVE_BATCH_SIZE, 
			removed_positions, 
			&position);
		for (uint32_t current = 0; current < removed_count; ++current)
			__fwd_flow_storage_remove_position(
				flow_storage, ip_view.index, removed_positions[current], ip_view.position_offset);

		total_removed_count += removed_count;
	}

	return total_removed_count;
}

#endif /* FWD_FLOW_STORAGE_H */