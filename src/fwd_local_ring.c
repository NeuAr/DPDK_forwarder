#include <stddef.h>
#include <stdint.h>

#include <rte_bitops.h>
#include <rte_branch_prediction.h>
#include <rte_common.h>
#include <rte_config.h>
#include <rte_errno.h>
#include <rte_malloc.h>

#include "fwd_errno.h"
#include "fwd_local_ring.h"

struct fwd_local_ring* fwd_local_ring_create(uint32_t capacity, int32_t socket_id) {
	capacity = rte_align32pow2(capacity);
	if (unlikely(capacity == 0)) {
		rte_errno = FWD_ERROR_CONVERTING_VALUE_TO_POWER_OF_2;
		return nullptr;
	}

	size_t total_size = capacity * sizeof(void*) + sizeof(struct fwd_local_ring);
	struct fwd_local_ring* local_ring = rte_zmalloc_socket("local_ring", total_size, RTE_CACHE_LINE_SIZE, socket_id);
	if (unlikely(local_ring == nullptr)) {
		rte_errno = FWD_ERROR_MEMORY_ALLOCATION;
		return nullptr;
	}

	local_ring->capacity = capacity;
	local_ring->mask = capacity - 1;
	return local_ring;
}

void fwd_local_ring_free(struct fwd_local_ring* local_ring) {
	if (local_ring != nullptr)
		rte_free(local_ring);
}