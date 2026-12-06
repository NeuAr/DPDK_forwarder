#ifndef FWD_FLOW_H
#define FWD_FLOW_H

#include <stddef.h>
#include <stdint.h>

#include <rte_common.h>
#include <rte_config.h>

#include "fwd_5tuple.h"
#include "fwd_common.h"

enum fwd_update_type : uint8_t {
	FWD_UPDATE_RX = 0,
	FWD_UPDATE_TX = 1,
	FWD_UPDATE_RX_TX = 2
};

struct fwd_update {
	union {
		union fwd_ipv4_5tuple ipv4_5tuple;
		union fwd_ipv6_5tuple ipv6_5tuple;
	};
	uint64_t timestamp;
	uint32_t size;
	enum fwd_ip_version ip_version;
	enum fwd_update_type type;
} __rte_cache_aligned;

struct fwd_flow {
	struct {
		uint64_t version;
		uint64_t last_update;
		uint64_t rx_count;
		uint64_t rx_size;
		uint64_t tx_count;
		uint64_t tx_size;
	} __rte_cache_aligned;
	union {
		union fwd_ipv4_5tuple ipv4_5tuple;
		union fwd_ipv6_5tuple ipv6_5tuple;
	};
	enum fwd_ip_version ip_version;
};

static_assert(sizeof(struct fwd_flow) == 2 * RTE_CACHE_LINE_SIZE);
static_assert(offsetof(struct fwd_flow, ipv4_5tuple) == RTE_CACHE_LINE_SIZE);

#endif /* FWD_FLOW_H */