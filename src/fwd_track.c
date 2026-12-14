#include <assert.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>

#include <rte_branch_prediction.h>
#include <rte_common.h>
#include <rte_cycles.h>
#include <rte_prefetch.h>

#include "fwd_common.h"
#include "fwd_configuration.h"
#include "fwd_flow.h"
#include "fwd_flow_storage.h"
#include "fwd_log.h"
#include "fwd_track.h"
#include "fwd_update_bus.h"

constexpr uint32_t FWD_TRACK_BATCH_SIZE = 64;
constexpr uint32_t FWD_TRACK_MAXIMUM_PROCESSED_BATCH_COUNT = 4;

static __rte_always_inline void __fwd_track_free_update_batch(
	struct fwd_update_bus* update_bus, struct fwd_update* const* update_batch, uint32_t count) {
	assert(update_bus != nullptr);
	assert(update_batch != nullptr);
	assert(count > 0);

	for (uint32_t current = 0; current < count; ++current)
		rte_cldemote(update_batch[current]);

	[[maybe_unused]] uint32_t freed_count = fwd_update_bus_enqueue_free(update_bus, update_batch, count);
	assert(freed_count == count);
}

static __rte_always_inline bool __fwd_track_process_update_batch(
	struct fwd_forward_lcore_config* forward_lcore_config, uint64_t current_timestamp) {
	assert(forward_lcore_config != nullptr);

	const struct fwd_global_config* global_config = forward_lcore_config->global_config;
	assert(global_config != nullptr);

	struct fwd_update_bus* update_bus = forward_lcore_config->update_bus;
	assert(update_bus != nullptr);

	struct fwd_flow_storage* flow_storage = forward_lcore_config->flow_storage;
	assert(flow_storage != nullptr);

	struct fwd_update* update_batch[FWD_TRACK_BATCH_SIZE];
	uint32_t received_count = fwd_update_bus_dequeue_completed(update_bus, update_batch, FWD_TRACK_BATCH_SIZE);
	if (received_count == 0)
		return false;

	uint64_t flow_idle_timeout = global_config->flow_idle_timeout_tsc;
	bool set_results[FWD_TRACK_BATCH_SIZE];
	uint32_t set_count = fwd_flow_storage_set_batch(
		flow_storage, update_batch, received_count, flow_idle_timeout, set_results);
	if (likely(set_count == received_count)) {
		__fwd_track_free_update_batch(update_bus, update_batch, received_count);
		return true;
	}

	assert(received_count > set_count);

	enum fwd_overflow_mode overflow_mode = global_config->flow_storage_overflow_mode;
	uint64_t running_time = current_timestamp - global_config->timestamp_base_tsc;
	uint32_t expired_count = 0;
	if (likely(running_time > flow_idle_timeout)) {
		uint64_t expired_timestamp = current_timestamp - flow_idle_timeout;
		if (overflow_mode == FWD_OVERFLOW_MODE_REJECT_NEW) {
			expired_count = fwd_flow_storage_remove_all_expired(flow_storage, expired_timestamp, FWD_IPV4);
			expired_count += fwd_flow_storage_remove_all_expired(flow_storage, expired_timestamp, FWD_IPV6);
		}
		else if (overflow_mode == FWD_OVERFLOW_MODE_REMOVE_OLDEST) {
			expired_count = fwd_flow_storage_remove_expired(flow_storage, expired_timestamp, FWD_IPV4);
			expired_count += fwd_flow_storage_remove_expired(flow_storage, expired_timestamp, FWD_IPV6);
		}
	}

	uint32_t update_batch_size = received_count;
	struct fwd_update** current_update_batch = update_batch;
	struct fwd_update* retry_update_batch[FWD_TRACK_BATCH_SIZE];
	if (expired_count > 0) {
		uint32_t unset_count = received_count - set_count;
		uint32_t retry_count = 0;
		for (uint32_t current = 0; current < received_count; ++current) {
			if (set_results[current])
				continue;

			retry_update_batch[retry_count] = update_batch[current];
			++retry_count;
			if (retry_count == unset_count)
				break;
		}

		assert(retry_count == unset_count);

		set_count += fwd_flow_storage_set_batch(
			flow_storage, retry_update_batch, unset_count, flow_idle_timeout, set_results);
		if (likely(set_count == received_count)) {
			__fwd_track_free_update_batch(update_bus, update_batch, received_count);
			return true;
		}

		update_batch_size = unset_count;
		current_update_batch = retry_update_batch;
	}

	uint64_t overflow_flow_storage_count;
	if (overflow_mode == FWD_OVERFLOW_MODE_REMOVE_OLDEST) {
		overflow_flow_storage_count = 0;
		for (uint32_t current = 0; current < update_batch_size; ++current) {
			if (set_results[current])
				continue;

			struct fwd_update* update = current_update_batch[current];
			assert(update != nullptr);

			if (!fwd_flow_storage_set(flow_storage, update, flow_idle_timeout)) {
				++overflow_flow_storage_count;
				[[maybe_unused]] bool removed = fwd_flow_storage_remove_minimum(flow_storage, update->ip_version);
				assert(removed);

				[[maybe_unused]] bool set_result = fwd_flow_storage_set(flow_storage, update, flow_idle_timeout);
				assert(set_result);
			}
		}
	}
	else {
		overflow_flow_storage_count = received_count - set_count;
	}

	__fwd_track_free_update_batch(update_bus, update_batch, received_count);
	fwd_common_add_counter(&forward_lcore_config->overflow_flow_storage_count, overflow_flow_storage_count);
	return true;
}

int fwd_track(void* lcore_config_argument) {
	assert(lcore_config_argument != nullptr);

	struct fwd_track_lcore_config* lcore_config = lcore_config_argument;
	assert(lcore_config->forward_lcores != nullptr);

	FWD_LOG_DEBUG("Track lcore with ID %u has been started\n", lcore_config->lcore_id);

	const struct fwd_global_config* global_config = lcore_config->global_config;
	assert(global_config != nullptr);

	uint32_t forward_lcore_count = lcore_config->forward_lcore_count;
	for (uint32_t current = 0; current < lcore_config->forward_lcore_count; ++current) {
		struct fwd_forward_lcore_config* forward_lcore_config = lcore_config->forward_lcores[current];
		if (unlikely(forward_lcore_config == nullptr)) {
			--forward_lcore_count;
			continue;
		}

		FWD_LOG_DEBUG(
			"Track lcore with ID %u handles the forward lcore with ID %u\n", 
			lcore_config->lcore_id, 
			forward_lcore_config->lcore_id);
	}

	uint32_t forward_lcore_number = 0;
	while (forward_lcore_count > 0) {
		uint32_t current_forward_lcore = forward_lcore_number;
		++forward_lcore_number;
		if (forward_lcore_number == lcore_config->forward_lcore_count)
			forward_lcore_number = 0;

		struct fwd_forward_lcore_config* forward_lcore_config = lcore_config->forward_lcores[current_forward_lcore];
		if (unlikely(forward_lcore_config == nullptr))
			continue;

		uint64_t current_timestamp = rte_rdtsc();
		bool forward_completed = atomic_load_explicit(&forward_lcore_config->forward_completed, memory_order_acquire);
		if (unlikely(forward_completed)) {
			while (__fwd_track_process_update_batch(forward_lcore_config, current_timestamp)) {}
			if (unlikely(!fwd_flow_storage_branching_allowed(forward_lcore_config->flow_storage)))
				continue;

			forward_lcore_config->flow_storage_last_version_timestamp = current_timestamp;
			[[maybe_unused]] bool created = fwd_flow_storage_create_branch(forward_lcore_config->flow_storage);
			assert(created);

			atomic_store_explicit(&forward_lcore_config->track_completed, true, memory_order_release);
			lcore_config->forward_lcores[current_forward_lcore] = nullptr;
			--forward_lcore_count;
			continue;
		}

		for (uint32_t current = 0; current < FWD_TRACK_MAXIMUM_PROCESSED_BATCH_COUNT; ++current) {
			if (!__fwd_track_process_update_batch(forward_lcore_config, current_timestamp))
				break;
		}

		uint64_t last_version_timestamp = forward_lcore_config->flow_storage_last_version_timestamp;
		if (unlikely(current_timestamp - last_version_timestamp > global_config->flow_tracking_timeout_tsc)) {
			if (unlikely(!fwd_flow_storage_branching_allowed(forward_lcore_config->flow_storage))) {
				if (!forward_lcore_config->missed_tracking_counted) {
					forward_lcore_config->missed_tracking_counted = true;
					fwd_common_add_counter(&forward_lcore_config->missed_tracking_count, 1);
				}

				continue;
			}

			forward_lcore_config->flow_storage_last_version_timestamp = current_timestamp;
			forward_lcore_config->missed_tracking_counted = false;
			[[maybe_unused]] bool created = fwd_flow_storage_create_branch(forward_lcore_config->flow_storage);
			assert(created);
		}
	}

	FWD_LOG_DEBUG("Track lcore with ID %u has been completed\n", lcore_config->lcore_id);

	return EXIT_SUCCESS;
}