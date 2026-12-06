#ifndef FWD_INIT_H
#define FWD_INIT_H

#include <stdint.h>
#include <time.h>

#include <rte_ether.h>

#include "fwd_common.h"
#include "fwd_configuration.h"

struct fwd_init_config {
	char* rx_source;
	char* tx_destination;
	char* statistics_directory;
	uint32_t numa_node_id;
	uint32_t forward_lcore_count;
	uint32_t track_lcore_count;
	uint32_t io_lcore_count;
	uint32_t ipv4_flow_storage_capacity;
	uint32_t ipv6_flow_storage_capacity;
	uint32_t flow_idle_timeout_s;
	uint32_t flow_tracking_interval_ms;
	struct rte_ether_addr dst_mac;
	enum fwd_overflow_mode flow_storage_overflow_mode;
	enum fwd_network_mode network_mode;
	bool physical_cores_only;
	bool private_hugepages;
};

struct fwd_init_port {
	uint16_t id;
	struct rte_ether_addr mac;
};

struct fwd_init_arguments {
	struct timespec time_base;
	uint64_t tsc_hz;
	uint64_t timestamp_base_tsc;
	struct fwd_init_port src_port;
	struct fwd_init_port dst_port;
};

struct fwd_init_config* fwd_init_create_init_config(int argc, char** argv, const char* program_name);
void fwd_init_free_init_config(struct fwd_init_config* init_config);

struct fwd_init_arguments* fwd_init_create_init_arguments(
	uint16_t src_port_id, uint16_t dst_port_id, const struct rte_ether_addr* dst_mac, int32_t socket_id);
void fwd_init_free_init_arguments(struct fwd_init_arguments* init_arguments);

struct fwd_global_config* fwd_init_create_global_config(
	const struct fwd_init_config* init_config, const struct fwd_init_arguments* init_arguments);
void fwd_init_free_global_config(struct fwd_global_config* global_config);

struct fwd_forward_lcore_config* fwd_init_create_forward_lcore_config(
	const struct fwd_init_config* init_config, 
	const struct fwd_global_config* global_config, 
	unsigned int lcore_id, 
	uint16_t queue_id);
void fwd_init_free_forward_lcore_config(struct fwd_forward_lcore_config* forward_lcore_config);

struct fwd_track_lcore_config* fwd_init_create_track_lcore_config(
	const struct fwd_init_config* init_config, 
	const struct fwd_global_config* global_config, 
	struct fwd_forward_lcore_config* const* forward_lcore_configs, 
	unsigned int lcore_id, 
	uint32_t number);
void fwd_init_free_track_lcore_config(struct fwd_track_lcore_config* track_lcore_config);

struct fwd_io_lcore_config* fwd_init_create_io_lcore_config(
	const struct fwd_init_config* init_config, 
	const struct fwd_global_config* global_config, 
	struct fwd_forward_lcore_config* const* forward_lcore_configs, 
	unsigned int lcore_id, 
	uint32_t number);
void fwd_init_free_io_lcore_config(struct fwd_io_lcore_config* io_lcore_config);

#endif /* FWD_INIT_H */