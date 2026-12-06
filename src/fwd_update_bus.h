#ifndef FWD_UPDATE_BUS_H
#define FWD_UPDATE_BUS_H

#include <assert.h>
#include <stdint.h>

#include <rte_common.h>
#include <rte_ring.h>

#include "fwd_flow.h"

struct fwd_update_bus {
	struct rte_ring* completed;
	struct rte_ring* free;
	struct fwd_update* updates;
};

__rte_cold struct fwd_update_bus* fwd_update_bus_create(uint32_t capacity, int32_t socket_id, unsigned int number);
__rte_cold void fwd_update_bus_free(struct fwd_update_bus* update_bus);

static __rte_always_inline uint32_t fwd_update_bus_enqueue_free(
	struct fwd_update_bus* update_bus, struct fwd_update* const * updates, uint32_t count) {
	assert(update_bus != nullptr);

	return rte_ring_enqueue_burst(update_bus->free, (void* const *)updates, count, nullptr);
}

static __rte_always_inline uint32_t fwd_update_bus_dequeue_free(
	struct fwd_update_bus* update_bus, struct fwd_update** updates, uint32_t count) {
	assert(update_bus != nullptr);

	return rte_ring_dequeue_burst(update_bus->free, (void**)updates, count, nullptr);
}

static __rte_always_inline uint32_t fwd_update_bus_enqueue_completed(
	struct fwd_update_bus* update_bus, struct fwd_update* const * updates, uint32_t count) {
	assert(update_bus != nullptr);

	return rte_ring_enqueue_burst(update_bus->completed, (void* const *)updates, count, nullptr);
}

static __rte_always_inline uint32_t fwd_update_bus_dequeue_completed(
	struct fwd_update_bus* update_bus, struct fwd_update** updates, uint32_t count) {
	assert(update_bus != nullptr);

	return rte_ring_dequeue_burst(update_bus->completed, (void**)updates, count, nullptr);
}

#endif /* FWD_UPDATE_BUS_H */