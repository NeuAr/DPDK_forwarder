#include <assert.h>
#include <inttypes.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>

#include <rte_branch_prediction.h>
#include <rte_common.h>
#include <rte_config.h>
#include <rte_cycles.h>
#include <rte_eal.h>
#include <rte_errno.h>
#include <rte_ethdev.h>
#include <rte_launch.h>
#include <rte_lcore.h>
#include <rte_malloc.h>
#include <rte_mbuf.h>
#include <rte_mbuf_core.h>
#include <rte_memory.h>
#include <rte_mempool.h>

#include "fwd_configuration.h"
#include "fwd_eal.h"
#include "fwd_errno.h"
#include "fwd_forward.h"
#include "fwd_init.h"
#include "fwd_io.h"
#include "fwd_log.h"
#include "fwd_track.h"

constexpr char FWD_MAIN_DEFAULT_PROGRAM_NAME[] = "dpdk_forwarder";
constexpr uint32_t FWD_MAIN_PORT_COUNT = 2;
constexpr uint16_t FWD_MAIN_RX_DESCRIPTOR_COUNT = 1024;
constexpr uint16_t FWD_MAIN_TX_DESCRIPTOR_COUNT = 1024;
constexpr uint32_t FWD_MAIN_MEMPOOL_CACHE_SIZE = 256;
constexpr uint32_t FWD_MAIN_MEMPOOL_MINIMUM_ITEM_COUNT = 8191;
constexpr uint32_t FWD_MAIN_MEMPOOL_RESERVE_PERCENT = 10;
constexpr uint32_t FWD_MAIN_LINK_CHECK_INTERVAL_MS = 100;
constexpr uint32_t FWD_MAIN_LINK_CHECK_COUNT = 90;

static struct rte_mempool* __fwd_main_create_memory_pool(const struct fwd_init_config* init_config) {
	assert(init_config != nullptr);

	uint32_t queue_count = init_config->forward_lcore_count;
	constexpr uint32_t descriptor_count = FWD_MAIN_RX_DESCRIPTOR_COUNT + FWD_MAIN_TX_DESCRIPTOR_COUNT;
	constexpr uint32_t total_descriptor_count = FWD_MAIN_PORT_COUNT * descriptor_count;
	constexpr uint32_t mempool_cache_flush_threshold = FWD_MAIN_MEMPOOL_CACHE_SIZE * 3 / 2;
	uint32_t item_count = 
		queue_count * (total_descriptor_count + mempool_cache_flush_threshold + FWD_FORWARD_BATCH_SIZE);
	item_count += item_count * FWD_MAIN_MEMPOOL_RESERVE_PERCENT / 100;
	item_count = RTE_MAX(item_count, FWD_MAIN_MEMPOOL_MINIMUM_ITEM_COUNT);
	int node_id = (int)init_config->numa_node_id;
	struct rte_mempool* memory_pool = rte_pktmbuf_pool_create(
		"memory_pool", item_count, FWD_MAIN_MEMPOOL_CACHE_SIZE, 0, RTE_MBUF_DEFAULT_BUF_SIZE, node_id);
	if (unlikely(memory_pool == nullptr))
		rte_exit(EXIT_FAILURE, "Error during creating the memory pool: %s\n", fwd_strerror(rte_errno));

	return memory_pool;
}

static uint16_t __fwd_main_setup_port(
	const char* port_name, uint16_t queue_count, uint32_t socket_id, struct rte_mempool* memory_pool) {
	assert(port_name != nullptr);
	assert(memory_pool != nullptr);

	uint16_t port_id;
	int result = rte_eth_dev_get_port_by_name(port_name, &port_id);
	if (unlikely(result != 0))
		rte_exit(EXIT_FAILURE, "Port (%s) hasn't been found: %s\n", port_name, fwd_strerror(result));

	int port_socket_id = rte_eth_dev_socket_id(port_id);
	if (unlikely(port_socket_id != SOCKET_ID_ANY && (uint32_t)port_socket_id != socket_id))
		FWD_LOG_WARNING(
			"Port (%s) NUMA node %d differs from the used NUMA node %" PRIu32 "\n", 
			port_name, 
			port_socket_id, 
			socket_id);

	struct rte_eth_dev_info device_info;
	result = rte_eth_dev_info_get(port_id, &device_info);
	if (unlikely(result != 0))
		rte_exit(EXIT_FAILURE, "Error during getting the port (%s) information: %s\n", port_name, fwd_strerror(result));

	uint16_t maximum_queue_count = RTE_MIN(device_info.max_rx_queues, device_info.max_tx_queues);
	if (unlikely(queue_count > maximum_queue_count))
		rte_exit(
			EXIT_FAILURE, 
			"Queue count %" PRIu16 " is more than the maximum port (%s) queue count %" PRIu16 "\n", 
			queue_count,
			port_name, 
			maximum_queue_count);

	struct rte_eth_conf port_config = {};
	uint64_t rss_hash_functions = 
		(RTE_ETH_RSS_IP | RTE_ETH_RSS_TCP | RTE_ETH_RSS_UDP) & device_info.flow_type_rss_offloads;
	if (likely(queue_count > 1 && rss_hash_functions != 0)) {
		port_config.rxmode.mq_mode = RTE_ETH_MQ_RX_RSS;
		port_config.rx_adv_conf.rss_conf.rss_hf = rss_hash_functions;
	}

	if (device_info.rx_offload_capa & RTE_ETH_RX_OFFLOAD_IPV4_CKSUM)
		port_config.rxmode.offloads |= RTE_ETH_RX_OFFLOAD_IPV4_CKSUM;

	result = rte_eth_dev_configure(port_id, queue_count, queue_count, &port_config);
	if (unlikely(result != 0))
		rte_exit(EXIT_FAILURE, "Error during configuring the port (%s): %s\n", port_name, fwd_strerror(result));

	uint16_t rx_descriptor_count = FWD_MAIN_RX_DESCRIPTOR_COUNT;
	uint16_t tx_descriptor_count = FWD_MAIN_TX_DESCRIPTOR_COUNT;
	result = rte_eth_dev_adjust_nb_rx_tx_desc(port_id, &rx_descriptor_count, &tx_descriptor_count);
	if (unlikely(result != 0))
		rte_exit(
			EXIT_FAILURE, "Error during adjusting the port (%s) descriptors: %s\n", port_name, fwd_strerror(result));

	if (unlikely(rx_descriptor_count > FWD_MAIN_RX_DESCRIPTOR_COUNT || 
		tx_descriptor_count > FWD_MAIN_TX_DESCRIPTOR_COUNT))
		FWD_LOG_WARNING(
			"Port (%s) uses more descriptors than planned for the memory pool "
			"(RX: %" PRIu16 "/%" PRIu16 ", TX: %" PRIu16 "/%" PRIu16 ")\n", 
			port_name, 
			rx_descriptor_count, 
			FWD_MAIN_RX_DESCRIPTOR_COUNT, 
			tx_descriptor_count, 
			FWD_MAIN_TX_DESCRIPTOR_COUNT);

	unsigned int queue_socket_id = (unsigned int)socket_id;
	for (uint16_t queue_id = 0; queue_id < queue_count; ++queue_id) {
		result = rte_eth_rx_queue_setup(port_id, queue_id, rx_descriptor_count, queue_socket_id, nullptr, memory_pool);
		if (unlikely(result != 0))
			rte_exit(EXIT_FAILURE, 
				"Error during setting up the port (%s) RX queue with ID %" PRIu16 ": %s\n", 
				port_name, 
				queue_id, 
				fwd_strerror(result));

		result = rte_eth_tx_queue_setup(port_id, queue_id, tx_descriptor_count, queue_socket_id, nullptr);
		if (unlikely(result != 0))
			rte_exit(
				EXIT_FAILURE, 
				"Error during setting up the port (%s) TX queue with ID %" PRIu16 ": %s\n", 
				port_name, 
				queue_id, 
				fwd_strerror(result));
	}

	return port_id;
}

static void** __fwd_main_create_lcore_configs(
	const struct fwd_init_config* init_config, const struct fwd_global_config* global_config) {
	assert(init_config != nullptr);
	assert(global_config != nullptr);
	uint32_t total_lcore_count = 
		init_config->forward_lcore_count + init_config->track_lcore_count + init_config->io_lcore_count;
	assert(total_lcore_count > 0);

	int socket_id = (int)init_config->numa_node_id;
	void** lcore_configs = rte_zmalloc_socket(
		"lcore_configs", total_lcore_count * sizeof(void*), RTE_CACHE_LINE_SIZE, socket_id);
	if (unlikely(lcore_configs == nullptr))
		rte_exit(EXIT_FAILURE, "Error during allocation memory for the lcore configs\n");

	struct fwd_forward_lcore_config** forward_lcore_configs = rte_zmalloc_socket(
		"forward_lcore_configs", 
		init_config->forward_lcore_count * sizeof(struct fwd_forward_lcore_config*), 
		RTE_CACHE_LINE_SIZE, 
		socket_id);

	if (unlikely(forward_lcore_configs == nullptr))
		rte_exit(EXIT_FAILURE, "Error during allocation memory for the forward lcore configs\n");

	uint32_t track_lcore_offset = init_config->forward_lcore_count;
	uint32_t io_lcore_offset = init_config->forward_lcore_count + init_config->track_lcore_count;
	assert(track_lcore_offset > 0);
	assert(io_lcore_offset > track_lcore_offset);

	unsigned int lcore_id;
	uint32_t current = 0;
	RTE_LCORE_FOREACH_WORKER(lcore_id) {
		if (current >= io_lcore_offset) {
			struct fwd_io_lcore_config* io_lcore_config = fwd_init_create_io_lcore_config(
				init_config, global_config, forward_lcore_configs, lcore_id, current - io_lcore_offset);
			assert(io_lcore_config != nullptr);

			lcore_configs[current] = io_lcore_config;
		}
		else if (current >= track_lcore_offset) {
			struct fwd_track_lcore_config* track_lcore_config = fwd_init_create_track_lcore_config(
				init_config, global_config, forward_lcore_configs, lcore_id, current - track_lcore_offset);
			assert(track_lcore_config != nullptr);

			lcore_configs[current] = track_lcore_config;
		}
		else {
			struct fwd_forward_lcore_config* forward_lcore_config = fwd_init_create_forward_lcore_config(
				init_config, global_config, lcore_id, (uint16_t)current);
			assert(forward_lcore_config != nullptr);

			lcore_configs[current] = forward_lcore_config;
			forward_lcore_configs[current] = forward_lcore_config;
		}

		++current;
	}

	assert(current == total_lcore_count);

	rte_free(forward_lcore_configs);
	return lcore_configs;
}

static void __fwd_main_free_lcore_configs(void** lcore_configs, const struct fwd_init_config* init_config) {
	assert(init_config != nullptr);
	if (lcore_configs == nullptr)
		return;

	uint32_t total_lcore_count = 
		init_config->forward_lcore_count + init_config->track_lcore_count + init_config->io_lcore_count;
	assert(total_lcore_count > 0);

	uint32_t track_lcore_offset = init_config->forward_lcore_count;
	uint32_t io_lcore_offset = init_config->forward_lcore_count + init_config->track_lcore_count;
	assert(track_lcore_offset > 0);
	assert(io_lcore_offset > track_lcore_offset);

	for (uint32_t current = 0; current < total_lcore_count; ++current) {
		void* current_lcore_config = lcore_configs[current];
		if (current_lcore_config == nullptr)
			continue;

		if (current >= io_lcore_offset)
			fwd_init_free_io_lcore_config(current_lcore_config);
		else if (current >= track_lcore_offset)
			fwd_init_free_track_lcore_config(current_lcore_config);
		else
			fwd_init_free_forward_lcore_config(current_lcore_config);
	}

	rte_free(lcore_configs);
}

static void __fwd_main_start_port(const char* port_name, uint16_t port_id) {
	assert(port_name != nullptr);

	int result = rte_eth_dev_start(port_id);
	if (unlikely(result != 0))
		rte_exit(EXIT_FAILURE, "Error during starting the port (%s): %s\n", port_name, fwd_strerror(result));
}

static void __fwd_main_stop_port(const char* port_name, uint16_t port_id) {
	assert(port_name != nullptr);

	int result = rte_eth_dev_stop(port_id);
	if (unlikely(result != 0))
		FWD_LOG_WARNING("Error during stopping the port (%s): %s\n", port_name, fwd_strerror(result));
}

static void __fwd_main_enable_port_promiscuous(const char* port_name, uint16_t port_id) {
	assert(port_name != nullptr);

	int result = rte_eth_promiscuous_enable(port_id);
	if (unlikely(result != 0))
		FWD_LOG_WARNING(
			"Error during enabling the promiscuous mode of the port (%s): %s\n", port_name, fwd_strerror(result));
}

static void __fwd_main_wait_port_link(const char* port_name, uint16_t port_id) {
	assert(port_name != nullptr);

	for (uint32_t current = 0; current < FWD_MAIN_LINK_CHECK_COUNT; ++current) {
		if (atomic_load_explicit(&fwd_force_quit, memory_order_acquire))
			return;

		struct rte_eth_link link_data = {};
		int result = rte_eth_link_get_nowait(port_id, &link_data);
		if (unlikely(result != 0)) {
			FWD_LOG_WARNING("Error during getting the port link data (%s): %s\n", port_name, fwd_strerror(result));
			return;
		}

		if (link_data.link_status == RTE_ETH_LINK_UP) {
			FWD_LOG_INFO("Port link (%s) is up\n", port_name);
			return;
		}

		rte_delay_ms(FWD_MAIN_LINK_CHECK_INTERVAL_MS);
	}

	FWD_LOG_WARNING("Port link (%s) is down\n", port_name);
}

static void __fwd_main_launch_lcores(void** lcore_configs, const struct fwd_init_config* init_config) {
	assert(lcore_configs != nullptr);
	assert(init_config != nullptr);

	uint32_t track_lcore_offset = init_config->forward_lcore_count;
	uint32_t io_lcore_offset = init_config->forward_lcore_count + init_config->track_lcore_count;
	assert(track_lcore_offset > 0);
	assert(io_lcore_offset > track_lcore_offset);

	unsigned int lcore_id;
	uint32_t current = 0;
	RTE_LCORE_FOREACH_WORKER(lcore_id) {
		lcore_function_t* lcore_function = fwd_forward;
		if (current >= io_lcore_offset)
			lcore_function = fwd_io;
		else if (current >= track_lcore_offset)
			lcore_function = fwd_track;

		int result = rte_eal_remote_launch(lcore_function, lcore_configs[current], lcore_id);
		if (unlikely(result != 0))
			rte_exit(EXIT_FAILURE, "Error during launching the lcore with ID %u: %s\n", lcore_id, fwd_strerror(result));

		++current;
	}

	[[maybe_unused]] uint32_t total_lcore_count = 
		init_config->forward_lcore_count + init_config->track_lcore_count + init_config->io_lcore_count;
	assert(current == total_lcore_count);
}

static bool __fwd_main_wait_lcores(void) {
	bool execution_result = true;
	unsigned int lcore_id;
	RTE_LCORE_FOREACH_WORKER(lcore_id) {
		int result = rte_eal_wait_lcore(lcore_id);
		if (unlikely(result != 0)) {
			FWD_LOG_ERROR("Lcore with ID %u has finished with the code %d\n", lcore_id, result);
			execution_result = false;
		}
	}

	return execution_result;
}

static void __fwd_main_signal_handler(int signal_number) {
	if (signal_number == SIGINT || signal_number == SIGTERM)
		atomic_store_explicit(&fwd_force_quit, true, memory_order_release);
}

int main(int argc, char **argv) {
	if (unlikely(argv == nullptr))
		rte_exit(EXIT_FAILURE, "Program command line argument list is empty\n");

	if (signal(SIGINT, __fwd_main_signal_handler) == SIG_ERR)
		rte_exit(EXIT_FAILURE, "Error during setting the signal handler: %d\n", SIGINT);

	if (signal(SIGTERM, __fwd_main_signal_handler) == SIG_ERR)
		rte_exit(EXIT_FAILURE, "Error during setting the signal handler: %d\n", SIGTERM);

	const char* program_name = (argc > 0) ? argv[0] : FWD_MAIN_DEFAULT_PROGRAM_NAME;
	struct fwd_init_config* init_config =  fwd_init_create_init_config(argc, argv, program_name);
	assert(init_config != nullptr);

	struct fwd_eal_port_names* port_names = fwd_eal_create_port_names(init_config);
	assert(port_names != nullptr);

	struct fwd_eal_arguments* eal_arguments = fwd_eal_create_argument_list(init_config, port_names, program_name);
	assert(eal_arguments != nullptr);

	fwd_eal_init(eal_arguments);
	struct rte_mempool* memory_pool = __fwd_main_create_memory_pool(init_config);
	assert(memory_pool != nullptr);

	uint16_t queue_count = (uint16_t)init_config->forward_lcore_count;
	uint16_t src_port_id = __fwd_main_setup_port(port_names->src, queue_count, init_config->numa_node_id, memory_pool);
	uint16_t dst_port_id = __fwd_main_setup_port(port_names->dst, queue_count, init_config->numa_node_id, memory_pool);

	struct fwd_init_arguments* init_arguments = fwd_init_create_init_arguments(
		src_port_id, dst_port_id, &init_config->dst_mac, (int32_t)init_config->numa_node_id);
	assert(init_arguments != nullptr);

	struct fwd_global_config* global_config = fwd_init_create_global_config(init_config, init_arguments);
	assert(global_config != nullptr);

	void** lcore_configs = __fwd_main_create_lcore_configs(init_config, global_config);
	assert(lcore_configs != nullptr);

	__fwd_main_start_port(port_names->dst, dst_port_id);
	__fwd_main_start_port(port_names->src, src_port_id);
	__fwd_main_enable_port_promiscuous(port_names->src, src_port_id);

	__fwd_main_wait_port_link(port_names->src, src_port_id);
	__fwd_main_wait_port_link(port_names->dst, dst_port_id);

	__fwd_main_launch_lcores(lcore_configs, init_config);

	bool execution_result = __fwd_main_wait_lcores();

	__fwd_main_stop_port(port_names->src, src_port_id);
	__fwd_main_stop_port(port_names->dst, dst_port_id);

	__fwd_main_free_lcore_configs(lcore_configs, init_config);
	fwd_init_free_global_config(global_config);
	fwd_init_free_init_arguments(init_arguments);

	rte_eth_dev_close(dst_port_id);
	rte_eth_dev_close(src_port_id);

	rte_mempool_free(memory_pool);
	rte_eal_cleanup();

	fwd_eal_free_argument_list(eal_arguments);
	fwd_eal_free_port_names(port_names);
	fwd_init_free_init_config(init_config);

	return execution_result ? EXIT_SUCCESS : EXIT_FAILURE;
}