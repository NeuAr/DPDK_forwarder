#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <time.h>

#include <rte_branch_prediction.h>
#include <rte_byteorder.h>
#include <rte_cycles.h>
#include <rte_errno.h>
#include <rte_time.h>

#include "fwd_configuration.h"
#include "fwd_flow.h"
#include "fwd_flow_storage.h"
#include "fwd_io.h"
#include "fwd_log.h"

constexpr uint32_t FWD_IO_TIME_STRING_SIZE = sizeof("00.00.0000 00:00:00.000");

static inline const char* __fwd_io_get_proto_name(uint8_t proto) {
	switch (proto) {
		case IPPROTO_TCP:
			return "TCP";
		case IPPROTO_UDP:
			return "UDP";
		case IPPROTO_ICMP:
			return "ICMP";
		case IPPROTO_ICMPV6:
			return "ICMP6";
		default:
			return "UNKNOWN";
	}
}

static inline struct timespec __fwd_io_convert_tsc_to_unix_time(
	uint64_t timestamp, const struct fwd_global_config* global_config) {
	assert(global_config != nullptr);

	uint64_t elapsed_tsc = timestamp - global_config->timestamp_base_tsc;
	uint64_t elapsed_seconds_ns = elapsed_tsc / global_config->tsc_hz * NS_PER_S;
	uint64_t elapsed_subseconds_ns = elapsed_tsc % global_config->tsc_hz * NS_PER_S / global_config->tsc_hz;
	uint64_t unix_time_ns = rte_timespec_to_ns(global_config->time_base) + elapsed_seconds_ns + elapsed_subseconds_ns;
	return rte_ns_to_timespec(unix_time_ns);
}

static inline bool __fwd_io_format_time(
	uint64_t timestamp, const struct fwd_global_config* global_config, char* result) {
	assert(global_config != nullptr);
	assert(result != nullptr);

	struct timespec unix_time = __fwd_io_convert_tsc_to_unix_time(timestamp, global_config);
	struct tm utc_time;
	if (unlikely(gmtime_r(&unix_time.tv_sec, &utc_time) == nullptr))
		return false;

	size_t time_length = strftime(result, FWD_IO_TIME_STRING_SIZE, "%d.%m.%Y %H:%M:%S", &utc_time);
	if (unlikely(time_length == 0))
		return false;

	uint32_t remaining_size = FWD_IO_TIME_STRING_SIZE - (uint32_t)time_length;
	int written_count = snprintf(
		result + time_length, remaining_size, ".%03ld", unix_time.tv_nsec / (NS_PER_S / MS_PER_S));
	if (unlikely(written_count < 0 || (uint32_t)written_count >= remaining_size))
		return false;

	return true;
}

static void __fwd_io_process_flow_header(const struct fwd_forward_lcore_config* forward_lcore_config) {
	assert(forward_lcore_config != nullptr);

	FILE* log_file = forward_lcore_config->flow_tracking_log;
	int result = fputs("Time;Src IP;Src port;Dst IP;Dst port;Proto;RX count;RX size;TX count;TX size\n", log_file);
	if (result < 0) {
		FWD_LOG_ERROR(
			"Error during writing the flow header for the lcore with ID %u: %s\n", 
			forward_lcore_config->lcore_id, 
			rte_strerror(errno));
	}

	if (unlikely(fflush(log_file) == EOF)) {
		FWD_LOG_ERROR(
			"Error during flushing the flow header for the lcore with ID %u: %s\n", 
			forward_lcore_config->lcore_id, 
			rte_strerror(errno));
	}
}

static void __fwd_io_process_flow(const struct fwd_flow* flow, const void* lcore_config_argument) {
	assert(flow != nullptr);
	assert(flow->ip_version == FWD_IPV4 || flow->ip_version == FWD_IPV6);
	assert(lcore_config_argument != nullptr);

	const struct fwd_forward_lcore_config* lcore_config = lcore_config_argument;
	const struct fwd_global_config* global_config = lcore_config->global_config;
	assert(global_config != nullptr);

	char src_ip[INET6_ADDRSTRLEN];
	char dst_ip[INET6_ADDRSTRLEN];
	uint16_t src_port;
	uint16_t dst_port;
	uint8_t proto;
	if (flow->ip_version == FWD_IPV6) {
		const union fwd_ipv6_5tuple *ipv6_5tuple = &flow->ipv6_5tuple;
		inet_ntop(AF_INET6, ipv6_5tuple->src_ip, src_ip, sizeof(src_ip));
		inet_ntop(AF_INET6, ipv6_5tuple->dst_ip, dst_ip, sizeof(dst_ip));
		src_port = rte_be_to_cpu_16(ipv6_5tuple->src_port);
		dst_port = rte_be_to_cpu_16(ipv6_5tuple->dst_port);
		proto = ipv6_5tuple->proto;
	}
	else {
		const union fwd_ipv4_5tuple *ipv4_5tuple = &flow->ipv4_5tuple;
		inet_ntop(AF_INET, &ipv4_5tuple->src_ip, src_ip, sizeof(src_ip));
		inet_ntop(AF_INET, &ipv4_5tuple->dst_ip, dst_ip, sizeof(dst_ip));
		src_port = rte_be_to_cpu_16(ipv4_5tuple->src_port);
		dst_port = rte_be_to_cpu_16(ipv4_5tuple->dst_port);
		proto = ipv4_5tuple->proto;
	}

	char formatted_time[FWD_IO_TIME_STRING_SIZE];
	if (!__fwd_io_format_time(flow->last_update, global_config, formatted_time)) {
		FWD_LOG_ERROR(
			"Error during formatting the flow timestamp %" PRIu64 " for the lcore with ID %u\n", 
			flow->last_update, 
			lcore_config->lcore_id);

		return;
	}

	FILE* log_file = lcore_config->flow_tracking_log;
	int result = fprintf(
		log_file, 
		"%s;%s;%" PRIu16 ";%s;%" PRIu16 ";%s;%" PRIu64 ";%" PRIu64 ";%" PRIu64 ";%" PRIu64 "\n",
		formatted_time, 
		src_ip,
		src_port,
		dst_ip,
		dst_port,
		__fwd_io_get_proto_name(proto),
		flow->rx_count,
		flow->rx_size,
		flow->tx_count,
		flow->tx_size);

	if (result < 0) {
		FWD_LOG_ERROR(
			"Error during writing the flow for the lcore with ID %u: %s\n", 
			lcore_config->lcore_id, 
			rte_strerror(errno));
	}
}

static bool __fwd_io_process_flow_batch(const struct fwd_forward_lcore_config* forward_lcore_config) {
	assert(forward_lcore_config != nullptr);

	bool reading_allowed = fwd_flow_storage_execute_for_changed(
		forward_lcore_config->flow_storage, __fwd_io_process_flow, forward_lcore_config);
	if (reading_allowed) {
		if (unlikely(fflush(forward_lcore_config->flow_tracking_log) == EOF)) {
			FWD_LOG_ERROR(
				"Error during flushing the flow batch for the lcore with ID %u: %s\n", 
				forward_lcore_config->lcore_id, 
				rte_strerror(errno));
		}
	}

	return reading_allowed;
}

static void __fwd_io_process_lcore_counters_header(const struct fwd_io_lcore_config* io_lcore_config) {
	assert(io_lcore_config != nullptr);

	FILE* log_file = io_lcore_config->lcore_counters_log;
	int result = fputs(
		"Time;"
		"Lcore ID;"
		"Invalid packets;"
		"Dropped packets;"
		"Not tracked packets;"
		"Lost packets;"
		"Dropped RX flows;"
		"Dropped TX flows;"
		"Flow storage overflows;"
		"Missed trackings\n", 
		log_file);

	if (result < 0) {
		FWD_LOG_ERROR(
			"Error during writing the lcore counters header by the lcore with ID %u: %s\n", 
			io_lcore_config->lcore_id, 
			rte_strerror(errno));
	}

	if (unlikely(fflush(log_file) == EOF)) {
		FWD_LOG_ERROR(
			"Error during flushing the lcore counters header by the lcore with ID %u: %s\n", 
			io_lcore_config->lcore_id, 
			rte_strerror(errno));
	}
}

static void __fwd_io_process_lcore_counters(
	const struct fwd_forward_lcore_config* forward_lcore_config, const struct fwd_io_lcore_config* io_lcore_config) {
	assert(forward_lcore_config != nullptr);
	assert(io_lcore_config != nullptr);

	const struct fwd_global_config* global_config = forward_lcore_config->global_config;
	assert(global_config != nullptr);

	uint64_t last_version_timestamp = forward_lcore_config->flow_storage_last_version_timestamp;
	char formatted_time[FWD_IO_TIME_STRING_SIZE];
	if (!__fwd_io_format_time(last_version_timestamp, global_config, formatted_time)) {
		FWD_LOG_ERROR(
			"Error during formatting the counters timestamp %" PRIu64 " for the lcore with ID %u\n", 
			last_version_timestamp, 
			forward_lcore_config->lcore_id);

		return;
	}

	uint64_t invalid_packet_count = atomic_load_explicit(
		&forward_lcore_config->invalid_packet_count, memory_order_relaxed);
	uint64_t dropped_packet_count = atomic_load_explicit(
		&forward_lcore_config->dropped_packet_count, memory_order_relaxed);
	uint64_t not_tracked_packet_count = atomic_load_explicit(
		&forward_lcore_config->not_tracked_packet_count, memory_order_relaxed);
	uint64_t lost_packet_count = atomic_load_explicit(
		&forward_lcore_config->lost_packet_count, memory_order_relaxed);
	uint64_t dropped_rx_flow_count = atomic_load_explicit(
		&forward_lcore_config->dropped_rx_flow_count, memory_order_relaxed);
	uint64_t dropped_tx_flow_count = atomic_load_explicit(
		&forward_lcore_config->dropped_tx_flow_count, memory_order_relaxed);
	uint64_t overflow_flow_storage_count = atomic_load_explicit(
		&forward_lcore_config->overflow_flow_storage_count, memory_order_relaxed);
	uint64_t missed_tracking_count = atomic_load_explicit(
		&forward_lcore_config->missed_tracking_count, memory_order_relaxed);
	FILE* log_file = io_lcore_config->lcore_counters_log;
	int result = fprintf(
		log_file, 
		"%s;%u;%" PRIu64 ";%" PRIu64 ";%" PRIu64 ";%" PRIu64 ";%" PRIu64 ";%" PRIu64 ";%" PRIu64 ";%" PRIu64 "\n",
		formatted_time,
		forward_lcore_config->lcore_id,
		invalid_packet_count,
		dropped_packet_count,
		not_tracked_packet_count,
		lost_packet_count,
		dropped_rx_flow_count,
		dropped_tx_flow_count,
		overflow_flow_storage_count,
		missed_tracking_count);

	if (result < 0) {
		FWD_LOG_ERROR(
			"Error during writing counters for the lcore with ID %u: %s\n", 
			forward_lcore_config->lcore_id, 
			rte_strerror(errno));
	}

	if (unlikely(fflush(log_file) == EOF)) {
		FWD_LOG_ERROR(
			"Error during flushing counters for the lcore with ID %u: %s\n", 
			forward_lcore_config->lcore_id, 
			rte_strerror(errno));
	}
}

int fwd_io(void* lcore_config_argument) {
	assert(lcore_config_argument != nullptr);

	struct fwd_io_lcore_config* lcore_config = lcore_config_argument;
	assert(lcore_config->forward_lcores != nullptr);

	FWD_LOG_DEBUG("IO lcore with ID %u has been started\n", lcore_config->lcore_id);

	uint32_t forward_lcore_count = lcore_config->forward_lcore_count;
	for (uint32_t current = 0; current < lcore_config->forward_lcore_count; ++current) {
		struct fwd_forward_lcore_config* forward_lcore_config = lcore_config->forward_lcores[current];
		if (unlikely(forward_lcore_config == nullptr)) {
			--forward_lcore_count;
			continue;
		}

		FWD_LOG_DEBUG(
			"IO lcore with ID %u handles the forward lcore with ID %u\n", 
			lcore_config->lcore_id, 
			forward_lcore_config->lcore_id);
		
		__fwd_io_process_flow_header(forward_lcore_config);
	}

	__fwd_io_process_lcore_counters_header(lcore_config);
	uint32_t forward_lcore_number = 0;
	while (forward_lcore_count > 0) {
		uint32_t current_forward_lcore = forward_lcore_number;
		++forward_lcore_number;
		if (forward_lcore_number == lcore_config->forward_lcore_count)
			forward_lcore_number = 0;

		struct fwd_forward_lcore_config* forward_lcore_config = lcore_config->forward_lcores[current_forward_lcore];
		if (unlikely(forward_lcore_config == nullptr))
			continue;

		bool track_completed = atomic_load_explicit(&forward_lcore_config->track_completed, memory_order_acquire);
		if (unlikely(track_completed)) {
			bool reading_allowed = __fwd_io_process_flow_batch(forward_lcore_config);
			if (reading_allowed)
				__fwd_io_process_lcore_counters(forward_lcore_config, lcore_config);
			
			--forward_lcore_count;
			lcore_config->forward_lcores[current_forward_lcore] = nullptr;
			continue;
		}

		bool reading_allowed = __fwd_io_process_flow_batch(forward_lcore_config);
		if (!reading_allowed)
			continue;

		__fwd_io_process_lcore_counters(forward_lcore_config, lcore_config);
		[[maybe_unused]] bool completed = fwd_flow_storage_complete_branch(forward_lcore_config->flow_storage);
		assert(completed);
	}

	FWD_LOG_DEBUG("IO lcore with ID %u has been completed\n", lcore_config->lcore_id);

	return EXIT_SUCCESS;
}