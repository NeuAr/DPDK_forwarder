#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include <rte_bitops.h>
#include <rte_branch_prediction.h>
#include <rte_common.h>
#include <rte_config.h>
#include <rte_errno.h>
#include <rte_malloc.h>
#include <rte_ring.h>

#include "fwd_errno.h"
#include "fwd_flow.h"
#include "fwd_update_bus.h"

__rte_cold struct fwd_update_bus* fwd_update_bus_create(uint32_t capacity, int32_t socket_id, unsigned int number) {
	capacity = rte_align32pow2(capacity);
	if (unlikely(capacity == 0)) {
		rte_errno = FWD_ERROR_CONVERTING_VALUE_TO_POWER_OF_2;
		return nullptr;
	}

	if (unlikely(capacity == 1)) {
		rte_errno = FWD_ERROR_CAPACITY_IS_INCORRECT;
		return nullptr;
	}

	char name[28];
	snprintf(name, sizeof(name), "update_bus_%u", number);
	struct fwd_update_bus* update_bus = rte_zmalloc_socket(
		name, sizeof(struct fwd_update_bus), RTE_CACHE_LINE_SIZE, socket_id);
	if (unlikely(update_bus == nullptr)) {
		rte_errno = FWD_ERROR_MEMORY_ALLOCATION;
		return nullptr;
	}

	unsigned int flags = RING_F_SP_ENQ | RING_F_SC_DEQ;
	snprintf(name, sizeof(name), "ub_completed_%u", number);
	update_bus->completed = rte_ring_create(name, capacity, socket_id, flags);
	if (unlikely(update_bus->completed == nullptr)) {
		FWD_SAFE_RTE_ERRNO(fwd_update_bus_free(update_bus));
		return nullptr;
	}

	snprintf(name, sizeof(name), "ub_free_%u", number);
	update_bus->free = rte_ring_create(name, capacity, socket_id, flags);
	if (unlikely(update_bus->free == nullptr)) {
		FWD_SAFE_RTE_ERRNO(fwd_update_bus_free(update_bus));
		return nullptr;
	}

	uint32_t update_count = capacity - 1;
	size_t updates_size = update_count * sizeof(struct fwd_update);
	snprintf(name, sizeof(name), "ub_updates_%u", number);
	update_bus->updates = rte_zmalloc_socket(name, updates_size, RTE_CACHE_LINE_SIZE, socket_id);
	if (unlikely(update_bus->updates == nullptr)) {
		fwd_update_bus_free(update_bus);
		rte_errno = FWD_ERROR_MEMORY_ALLOCATION;
		return nullptr;
	}

	for (uint32_t current = 0; current < update_count; ++current) {
		int result = rte_ring_enqueue(update_bus->free, &update_bus->updates[current]);
		if (unlikely(result != 0)) {
			fwd_update_bus_free(update_bus);
			rte_errno = FWD_ERROR_FILLING_RING;
			return nullptr;
		}
	}

	return update_bus;
}

__rte_cold void fwd_update_bus_free(struct fwd_update_bus* update_bus) {
	if (update_bus == nullptr)
		return;

	if (update_bus->completed != nullptr)
		rte_ring_free(update_bus->completed);

	if (update_bus->free != nullptr)
		rte_ring_free(update_bus->free);

	if (update_bus->updates != nullptr)
		rte_free(update_bus->updates);

	rte_free(update_bus);
}