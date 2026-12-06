#include <stdint.h>

#include <rte_branch_prediction.h>
#include <rte_common.h>
#include <rte_errno.h>

#include "fwd_errno.h"
#include "fwd_flow.h"
#include "fwd_update_bus.h"
#include "fwd_update_pool.h"

bool fwd_update_pool_init(
	struct fwd_update_pool* update_pool, 
	struct fwd_update_bus* update_bus, 
	struct fwd_update** update_buffer, 
	uint32_t capacity, 
	uint32_t refill_threshold) {
	if (unlikely(capacity == 0)) {
		rte_errno = FWD_ERROR_CAPACITY_IS_INCORRECT;
		return false;
	}

	if (unlikely(update_pool == nullptr || update_bus == nullptr || update_buffer == nullptr)) {
		rte_errno = FWD_ERROR_NULL_POINTER;
		return false;
	}

	update_pool->update_bus = update_bus;
	update_pool->updates = update_buffer;
	update_pool->capacity = capacity;
	update_pool->refill_threshold = refill_threshold;
	update_pool->size = 0;
	update_pool->head = 0;
	update_pool->filled = 0;
	return true;
}