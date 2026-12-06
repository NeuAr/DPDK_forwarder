#ifndef FWD_CONFIGURATION_H
#define FWD_CONFIGURATION_H

#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

#include <rte_common.h>
#include <rte_ether.h>

#include "fwd_common.h"
#include "fwd_flow_storage.h"
#include "fwd_update_bus.h"

#define FWD_CHECK_IPV4_HEADER_CHECKSUM
#define FWD_RECALCULATE_IPV4_HEADER_NONE_CHECKSUM

extern _Atomic bool fwd_force_quit;

struct fwd_global_config {
	uint64_t tsc_hz;
	uint64_t timestamp_base_tsc;
	const struct timespec* time_base;
	uint64_t flow_idle_timeout_tsc;
	uint64_t flow_tracking_timeout_tsc;
	const struct rte_ether_addr* src_mac;
	const struct rte_ether_addr* dst_mac;
	uint16_t src_port_id;
	uint16_t dst_port_id;
	enum fwd_overflow_mode flow_storage_overflow_mode;
} __rte_cache_aligned;

struct fwd_forward_lcore_config {
	struct {
		const struct fwd_global_config* global_config;
		struct fwd_update_bus* update_bus;
		struct fwd_flow_storage* flow_storage;
		FILE* flow_tracking_log;
		unsigned int lcore_id;
		uint16_t src_queue_id;
		uint16_t dst_queue_id;
		_Atomic bool forward_completed;
		_Atomic bool track_completed;
	} __rte_cache_aligned;
	struct {
		_Atomic uint64_t invalid_packet_count;
		_Atomic uint64_t dropped_packet_count;
		_Atomic uint64_t not_tracked_packet_count;
		_Atomic uint64_t lost_packet_count;
		_Atomic uint64_t dropped_rx_flow_count;
		_Atomic uint64_t dropped_tx_flow_count;
	} __rte_cache_aligned;
	struct {
		_Atomic uint64_t overflow_flow_storage_count;
		_Atomic uint64_t missed_tracking_count;
		uint64_t flow_storage_last_version_timestamp;
		bool missed_tracking_counted;
	} __rte_cache_aligned;
};

struct fwd_track_lcore_config {
	const struct fwd_global_config* global_config;
	struct fwd_forward_lcore_config** forward_lcores;
	uint32_t forward_lcore_count;
	unsigned int lcore_id;
} __rte_cache_aligned;

struct fwd_io_lcore_config {
	const struct fwd_global_config* global_config;
	struct fwd_forward_lcore_config** forward_lcores;
	FILE* lcore_counters_log;
	uint32_t forward_lcore_count;
	unsigned int lcore_id;
} __rte_cache_aligned;

#endif /* FWD_CONFIGURATION_H */