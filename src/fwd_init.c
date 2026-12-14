#include <assert.h>
#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#include <rte_branch_prediction.h>
#include <rte_cfgfile.h>
#include <rte_common.h>
#include <rte_config.h>
#include <rte_cycles.h>
#include <rte_errno.h>
#include <rte_ethdev.h>
#include <rte_ether.h>
#include <rte_malloc.h>

#include "fwd_common.h"
#include "fwd_configuration.h"
#include "fwd_errno.h"
#include "fwd_flow_storage.h"
#include "fwd_init.h"
#include "fwd_update_bus.h"

constexpr char FWD_INIT_CONFIG_PATH_ARGUMENT_NAME[] = "--config";
constexpr char FWD_INIT_LOG_FILE_PATH_FORMAT[] = "%s%s%s_%u.%s";
constexpr char FWD_INIT_LOG_EXTENSION[] = "csv";
constexpr char FWD_INIT_FLOW_LOG_NAME[] = "flow_lcore";
constexpr char FWD_INIT_COUNTER_LOG_NAME[] = "counter_lcore";
constexpr uint32_t FWD_INIT_UPDATE_BUS_CAPACITY = 16384;

constexpr char FWD_INIT_CONFIG_OVERFLOW_MODE_REJECT_NEW[] = "reject_new";
constexpr char FWD_INIT_CONFIG_OVERFLOW_MODE_REMOVE_OLDEST[] = "remove_oldest";
constexpr char FWD_INIT_CONFIG_NETWORK_MODE_INTERFACE[] = "interface";
constexpr char FWD_INIT_CONFIG_NETWORK_MODE_PCAP[] = "pcap";
constexpr char FWD_INIT_CONFIG_NETWORK_MODE_AF_PACKET[] = "af_packet";
constexpr char FWD_INIT_CONFIG_NETWORK_MODE_PCI[] = "pci";

constexpr char FWD_INIT_CONFIG_NETWORK_SECTION[] = "net";
constexpr char FWD_INIT_CONFIG_LCORE_SECTION[] = "lcore";
constexpr char FWD_INIT_CONFIG_FLOW_SECTION[] = "flow";
constexpr char FWD_INIT_CONFIG_STATISTICS_SECTION[] = "statistics";
constexpr char FWD_INIT_CONFIG_MEMORY_SECTION[] = "memory";

constexpr char FWD_INIT_CONFIG_DST_MAC_ITEM[] = "dst_mac";
constexpr char FWD_INIT_CONFIG_NETWORK_MODE_ITEM[] = "mode";
constexpr char FWD_INIT_CONFIG_RX_SOURCE_ITEM[] = "rx_source";
constexpr char FWD_INIT_CONFIG_TX_DESTINATION_ITEM[] = "tx_destination";
constexpr char FWD_INIT_CONFIG_FORWARD_LCORE_COUNT_ITEM[] = "forward";
constexpr char FWD_INIT_CONFIG_TRACK_LCORE_COUNT_ITEM[] = "track";
constexpr char FWD_INIT_CONFIG_IO_LCORE_COUNT_ITEM[] = "io";
constexpr char FWD_INIT_CONFIG_NUMA_NODE_ID_ITEM[] = "numa_node_id";
constexpr char FWD_INIT_CONFIG_PHYSICAL_CORES_ONLY_ITEM[] = "physical_cores_only";
constexpr char FWD_INIT_CONFIG_IPV4_FLOW_STORAGE_CAPACITY_ITEM[] = "ipv4_capacity";
constexpr char FWD_INIT_CONFIG_IPV6_FLOW_STORAGE_CAPACITY_ITEM[] = "ipv6_capacity";
constexpr char FWD_INIT_CONFIG_FLOW_IDLE_TIMEOUT_ITEM[] = "idle_timeout_s";
constexpr char FWD_INIT_CONFIG_FLOW_EVICTION_MODE_ITEM[] = "eviction_mode";
constexpr char FWD_INIT_CONFIG_FLOW_TRACKING_INTERVAL_ITEM[] = "tracking_interval_ms";
constexpr char FWD_INIT_CONFIG_STATISTICS_DIRECTORY_ITEM[] = "dir";
constexpr char FWD_INIT_CONFIG_PRIVATE_HUGEPAGES_ITEM[] = "private_hugepages";

static const char* __fwd_init_get_config_path(int argc, char** argv) {
	assert(argv != nullptr);

	constexpr size_t config_path_argument_name_length = sizeof(FWD_INIT_CONFIG_PATH_ARGUMENT_NAME) - 1;
	for (int current = 1; current < argc; ++current) {
		const char* current_argument = argv[current];
		if (strncmp(current_argument, FWD_INIT_CONFIG_PATH_ARGUMENT_NAME, config_path_argument_name_length) != 0)
			continue;

		if (current_argument[config_path_argument_name_length] == '=')
			return current_argument + config_path_argument_name_length + 1;

		if (current_argument[config_path_argument_name_length] == '\0')
			return (current + 1 < argc) ? argv[current + 1] : "";
	}

	return nullptr;
}

static struct rte_cfgfile* __fwd_init_load_config(int argc, char** argv, const char* program_name) {
	assert(argv != nullptr);
	assert(program_name != nullptr);

	const char* config_path = __fwd_init_get_config_path(argc, argv);
	if (unlikely(config_path == nullptr))
		rte_exit(
			EXIT_FAILURE, 
			"Config path hasn't been pointed out. Use: %s %s=<file_path>\n", 
			program_name, 
			FWD_INIT_CONFIG_PATH_ARGUMENT_NAME);

	if (unlikely(config_path[0] == '\0'))
		rte_exit(
			EXIT_FAILURE, 
			"Config path is empty. Use: %s %s=<file_path>\n", 
			program_name, 
			FWD_INIT_CONFIG_PATH_ARGUMENT_NAME);

	struct stat file_metadata;
	if (unlikely(stat(config_path, &file_metadata) != 0))
		rte_exit(
			EXIT_FAILURE, "Error during reading the config file metadata (%s): %s\n", config_path, strerror(errno));

	if (unlikely(!S_ISREG(file_metadata.st_mode)))
		rte_exit(EXIT_FAILURE, "Config file (%s) isn't a regular file\n", config_path);

	struct rte_cfgfile* config = rte_cfgfile_load(config_path, 0);
	if (unlikely(config == nullptr))
		rte_exit(EXIT_FAILURE, "Error during loading the config file (%s)\n", config_path);

	return config;
}

static const char* __fwd_init_get_config_value(struct rte_cfgfile* config, const char* section, const char* name) {
	assert(config != nullptr);
	assert(section != nullptr);
	assert(name != nullptr);

	const char* value = rte_cfgfile_get_entry(config, section, name);
	if (unlikely(value == nullptr))
		rte_exit(EXIT_FAILURE, "Config item [%s:%s] doesn't exist\n", section, name);

	if (unlikely(value[0] == '\0'))
		rte_exit(EXIT_FAILURE, "Config value [%s:%s] is empty\n", section, name);

	size_t value_length = strlen(value);
	if (unlikely(value_length >= CFG_VALUE_LEN - 1))
		rte_exit(
			EXIT_FAILURE, 
			"Config value [%s:%s] length %zu is more than the maximum length %d\n", 
			section, 
			name, 
			value_length, 
			CFG_VALUE_LEN - 2);

	return value;
}

static char* __fwd_init_get_copied_config_value(struct rte_cfgfile* config, const char* section, const char* name) {
	assert(config != nullptr);
	assert(section != nullptr);
	assert(name != nullptr);

	const char* value = __fwd_init_get_config_value(config, section, name);
	assert(value != nullptr);

	char* copied_value = strdup(value);
	if (unlikely(copied_value == nullptr))
		rte_exit(EXIT_FAILURE, "Error during allocation memory for the config value [%s:%s]\n", section, name);

	return copied_value;
}

static bool __fwd_init_get_config_bool_value(struct rte_cfgfile* config, const char* section, const char* name) {
	assert(config != nullptr);
	assert(section != nullptr);
	assert(name != nullptr);

	const char* value = __fwd_init_get_config_value(config, section, name);
	assert(value != nullptr);

	if (strcmp(value, "true") == 0)
		return true;

	if (strcmp(value, "false") == 0)
		return false;

	rte_exit(EXIT_FAILURE, "Config value [%s:%s] isn't a bool value (%s)\n", section, name, value);
}

static uint32_t __fwd_init_get_config_uint32_value(struct rte_cfgfile* config, const char* section, const char* name) {
	assert(config != nullptr);
	assert(section != nullptr);
	assert(name != nullptr);

	const char* value = __fwd_init_get_config_value(config, section, name);
	assert(value != nullptr);

	if (!isdigit((unsigned char)value[0]))
		rte_exit(EXIT_FAILURE, "Config value [%s:%s] isn't an uint32_t value (%s)\n", section, name, value);

	char* end_symbol = nullptr;
	errno = 0;
	unsigned long long_value = strtoul(value, &end_symbol, 10);
	assert(end_symbol != nullptr);

	if (unlikely(*end_symbol != '\0' || errno != 0 || long_value > UINT32_MAX))
		rte_exit(EXIT_FAILURE, "Config value [%s:%s] isn't an uint32_t value (%s)\n", section, name, value);

	return (uint32_t)long_value;
}

static uint32_t __fwd_init_get_config_not_zero_uint32_value(
	struct rte_cfgfile* config, const char* section, const char* name) {
	assert(config != nullptr);
	assert(section != nullptr);
	assert(name != nullptr);

	uint32_t value = __fwd_init_get_config_uint32_value(config, section, name);
	if (unlikely(value == 0))
		rte_exit(EXIT_FAILURE, "Config value [%s:%s] is equal to 0\n", section, name);

	return value;
}

static enum fwd_overflow_mode __fwd_init_get_config_overflow_mode_value(
	struct rte_cfgfile* config, const char* section, const char* name) {
	assert(config != nullptr);
	assert(section != nullptr);
	assert(name != nullptr);

	const char* value = __fwd_init_get_config_value(config, section, name);
	assert(value != nullptr);

	if (strcmp(value, FWD_INIT_CONFIG_OVERFLOW_MODE_REJECT_NEW) == 0)
		return FWD_OVERFLOW_MODE_REJECT_NEW;

	if (strcmp(value, FWD_INIT_CONFIG_OVERFLOW_MODE_REMOVE_OLDEST) == 0)
		return FWD_OVERFLOW_MODE_REMOVE_OLDEST;

	rte_exit(
		EXIT_FAILURE, 
		"Config value [%s:%s] isn't a flow eviction mode value (%s) [%s|%s]\n", 
		section, 
		name, 
		value,
		FWD_INIT_CONFIG_OVERFLOW_MODE_REJECT_NEW,
		FWD_INIT_CONFIG_OVERFLOW_MODE_REMOVE_OLDEST);
}

static enum fwd_network_mode __fwd_init_get_config_network_mode_value(
	struct rte_cfgfile* config, const char* section, const char* name) {
	assert(config != nullptr);
	assert(section != nullptr);
	assert(name != nullptr);

	const char* value = __fwd_init_get_config_value(config, section, name);
	assert(value != nullptr);

	if (strcmp(value, FWD_INIT_CONFIG_NETWORK_MODE_INTERFACE) == 0)
		return FWD_NETWORK_MODE_INTERFACE;

	if (strcmp(value, FWD_INIT_CONFIG_NETWORK_MODE_PCAP) == 0)
		return FWD_NETWORK_MODE_PCAP;

	if (strcmp(value, FWD_INIT_CONFIG_NETWORK_MODE_AF_PACKET) == 0)
		return FWD_NETWORK_MODE_AF_PACKET;

	if (strcmp(value, FWD_INIT_CONFIG_NETWORK_MODE_PCI) == 0)
		return FWD_NETWORK_MODE_PCI;

	rte_exit(
		EXIT_FAILURE, 
		"Config value [%s:%s] isn't a network mode value (%s) [%s|%s|%s|%s]\n", 
		section, 
		name, 
		value,
		FWD_INIT_CONFIG_NETWORK_MODE_INTERFACE,
		FWD_INIT_CONFIG_NETWORK_MODE_PCAP,
		FWD_INIT_CONFIG_NETWORK_MODE_AF_PACKET, 
		FWD_INIT_CONFIG_NETWORK_MODE_PCI);
}

static FILE* __fwd_init_open_log_file(
	const char* log_path, const char* log_name, const char* log_extension, unsigned int lcore_id) {
	assert(log_path != nullptr);
	assert(log_name != nullptr);
	assert(log_extension != nullptr);

	size_t log_path_length = strlen(log_path);
	bool has_path_separator = log_path_length > 0 && log_path[log_path_length - 1] == '/';
	const char* path_separator = has_path_separator ? "" : "/";
	char log_file_path[PATH_MAX];
	int written_count = snprintf(
		log_file_path, 
		sizeof(log_file_path), 
		FWD_INIT_LOG_FILE_PATH_FORMAT, 
		log_path, 
		path_separator, 
		log_name, 
		lcore_id, 
		log_extension);

	if (unlikely(written_count < 0 || written_count >= PATH_MAX))
		rte_exit(
			EXIT_FAILURE, 
			"Log file (%s) path length %d is more than maximum length %d for the lcore with ID %u\n", 
			log_name, 
			written_count, 
			PATH_MAX - 1, 
			lcore_id);

	FILE* log_file = fopen(log_file_path, "a");
	if (unlikely(log_file == nullptr))
		rte_exit(EXIT_FAILURE, "Error during opening the log file (%s): %s\n", log_file_path, strerror(errno));

	return log_file;
}

static struct fwd_forward_lcore_config** __fwd_init_create_forward_lcore_list(
	struct fwd_forward_lcore_config* const* forward_lcore_configs, 
	uint32_t forward_lcore_count, 
	uint32_t group_lcore_count, 
	unsigned int lcore_id, 
	uint32_t number, 
	int socket_id, 
	uint32_t* result_count) {
	assert(forward_lcore_configs != nullptr);
	assert(group_lcore_count > 0 && group_lcore_count <= forward_lcore_count);
	assert(number < group_lcore_count);
	assert(result_count != nullptr);

	char name[28];
	snprintf(name, sizeof(name), "forward_cfg_list_%u", lcore_id);
	size_t forward_lcore_list_size = forward_lcore_count * sizeof(struct fwd_forward_lcore_config*);
	struct fwd_forward_lcore_config** forward_lcore_list = rte_zmalloc_socket(
		name, forward_lcore_list_size, RTE_CACHE_LINE_SIZE, socket_id);
	if (unlikely(forward_lcore_list == nullptr))
		rte_exit(
			EXIT_FAILURE, 
			"Error during allocation memory for the forward lcore list for the lcore with ID %u\n", 
			lcore_id);

	uint32_t result_lcore_count = 0;
	for (uint32_t current = 0; current < forward_lcore_count; ++current) {
		if (current % group_lcore_count != number)
			continue;

		forward_lcore_list[result_lcore_count] = forward_lcore_configs[current];
		++result_lcore_count;
	}

	*result_count = result_lcore_count;
	return forward_lcore_list;
}

struct fwd_init_config* fwd_init_create_init_config(int argc, char** argv, const char* program_name) {
	assert(argv != nullptr);
	assert(program_name != nullptr);

	struct rte_cfgfile* config = __fwd_init_load_config(argc, argv, program_name);
	struct fwd_init_config* init_config = malloc(sizeof(struct fwd_init_config));
	if (unlikely(init_config == nullptr))
		rte_exit(EXIT_FAILURE, "Error during allocation memory for the configuration\n");

	init_config->flow_storage_overflow_mode = __fwd_init_get_config_overflow_mode_value(
		config, FWD_INIT_CONFIG_FLOW_SECTION, FWD_INIT_CONFIG_FLOW_EVICTION_MODE_ITEM);
	init_config->network_mode = __fwd_init_get_config_network_mode_value(
		config, FWD_INIT_CONFIG_NETWORK_SECTION, FWD_INIT_CONFIG_NETWORK_MODE_ITEM);
	init_config->physical_cores_only = __fwd_init_get_config_bool_value(
		config, FWD_INIT_CONFIG_LCORE_SECTION, FWD_INIT_CONFIG_PHYSICAL_CORES_ONLY_ITEM);
	init_config->private_hugepages = __fwd_init_get_config_bool_value(
		config, FWD_INIT_CONFIG_MEMORY_SECTION, FWD_INIT_CONFIG_PRIVATE_HUGEPAGES_ITEM);
	const char* dst_mac = __fwd_init_get_config_value(
		config, FWD_INIT_CONFIG_NETWORK_SECTION, FWD_INIT_CONFIG_DST_MAC_ITEM);
	assert(dst_mac != nullptr);

	if (unlikely(rte_ether_unformat_addr(dst_mac, &init_config->dst_mac) != 0))
		rte_exit(
			EXIT_FAILURE, 
			"Config value [%s:%s] isn't a MAC address value (%s)\n", 
			FWD_INIT_CONFIG_NETWORK_SECTION, 
			FWD_INIT_CONFIG_DST_MAC_ITEM, 
			dst_mac);

	init_config->numa_node_id = __fwd_init_get_config_uint32_value(
		config, FWD_INIT_CONFIG_LCORE_SECTION, FWD_INIT_CONFIG_NUMA_NODE_ID_ITEM);
	if (unlikely(init_config->numa_node_id >= RTE_MAX_NUMA_NODES))
		rte_exit(
			EXIT_FAILURE, 
			"Config value [%s:%s] (%" PRIu32 ") is greater than or equal to the maximum available value %d\n", 
			FWD_INIT_CONFIG_LCORE_SECTION, 
			FWD_INIT_CONFIG_NUMA_NODE_ID_ITEM, 
			init_config->numa_node_id,
			RTE_MAX_NUMA_NODES);

	init_config->forward_lcore_count = __fwd_init_get_config_not_zero_uint32_value(
		config, FWD_INIT_CONFIG_LCORE_SECTION, FWD_INIT_CONFIG_FORWARD_LCORE_COUNT_ITEM);
	init_config->track_lcore_count = __fwd_init_get_config_not_zero_uint32_value(
		config, FWD_INIT_CONFIG_LCORE_SECTION, FWD_INIT_CONFIG_TRACK_LCORE_COUNT_ITEM);
	if (unlikely(init_config->track_lcore_count > init_config->forward_lcore_count))
		rte_exit(
			EXIT_FAILURE, 
			"Track lcore count (%" PRIu32 ") is more than the forward lcore count (%" PRIu32 ")\n", 
			init_config->track_lcore_count, 
			init_config->forward_lcore_count);

	init_config->io_lcore_count = __fwd_init_get_config_not_zero_uint32_value(
		config, FWD_INIT_CONFIG_LCORE_SECTION, FWD_INIT_CONFIG_IO_LCORE_COUNT_ITEM);
	if (unlikely(init_config->io_lcore_count > init_config->forward_lcore_count))
		rte_exit(
			EXIT_FAILURE, 
			"IO lcore count (%" PRIu32 ") is more than the forward lcore count (%" PRIu32 ")\n", 
			init_config->io_lcore_count, 
			init_config->forward_lcore_count);

	uint64_t total_lcore_count = 
		(uint64_t)init_config->forward_lcore_count + init_config->track_lcore_count + init_config->io_lcore_count + 1;
	if (unlikely(total_lcore_count > RTE_MAX_LCORE))
		rte_exit(
			EXIT_FAILURE, 
			"Sum of lcores (%" PRIu64 ") is more than the maximum value %d\n", 
			total_lcore_count, 
			RTE_MAX_LCORE);

	init_config->ipv4_flow_storage_capacity = __fwd_init_get_config_not_zero_uint32_value(
		config, FWD_INIT_CONFIG_FLOW_SECTION, FWD_INIT_CONFIG_IPV4_FLOW_STORAGE_CAPACITY_ITEM);
	init_config->ipv6_flow_storage_capacity = __fwd_init_get_config_not_zero_uint32_value(
		config, FWD_INIT_CONFIG_FLOW_SECTION, FWD_INIT_CONFIG_IPV6_FLOW_STORAGE_CAPACITY_ITEM);
	init_config->flow_idle_timeout_s = __fwd_init_get_config_not_zero_uint32_value(
		config, FWD_INIT_CONFIG_FLOW_SECTION, FWD_INIT_CONFIG_FLOW_IDLE_TIMEOUT_ITEM);
	init_config->flow_tracking_interval_ms = __fwd_init_get_config_not_zero_uint32_value(
		config, FWD_INIT_CONFIG_STATISTICS_SECTION, FWD_INIT_CONFIG_FLOW_TRACKING_INTERVAL_ITEM);
	init_config->rx_source = __fwd_init_get_copied_config_value(
		config, FWD_INIT_CONFIG_NETWORK_SECTION, FWD_INIT_CONFIG_RX_SOURCE_ITEM);
	init_config->tx_destination = __fwd_init_get_copied_config_value(
		config, FWD_INIT_CONFIG_NETWORK_SECTION, FWD_INIT_CONFIG_TX_DESTINATION_ITEM);
	init_config->statistics_directory = __fwd_init_get_copied_config_value(
		config, FWD_INIT_CONFIG_STATISTICS_SECTION, FWD_INIT_CONFIG_STATISTICS_DIRECTORY_ITEM);
	if (unlikely(!fwd_common_check_writable_directory(init_config->statistics_directory)))
		rte_exit(
			EXIT_FAILURE, 
			"Config value [%s:%s] (%s) isn't a correct directory: %s\n", 
			FWD_INIT_CONFIG_STATISTICS_SECTION, 
			FWD_INIT_CONFIG_STATISTICS_DIRECTORY_ITEM, 
			init_config->statistics_directory, 
			fwd_strerror(rte_errno));

	rte_cfgfile_close(config);
	return init_config;
}

void fwd_init_free_init_config(struct fwd_init_config* init_config) {
	if (init_config == nullptr)
		return;

	if (init_config->rx_source != nullptr)
		free(init_config->rx_source);

	if (init_config->tx_destination != nullptr)
		free(init_config->tx_destination);

	if (init_config->statistics_directory != nullptr)
		free(init_config->statistics_directory);

	free(init_config);
}

struct fwd_init_arguments* fwd_init_create_init_arguments(
	uint16_t src_port_id, uint16_t dst_port_id, const struct rte_ether_addr* dst_mac, int32_t socket_id) {
	assert(dst_mac != nullptr);

	struct fwd_init_arguments* init_arguments = rte_zmalloc_socket(
		"init_arguments", sizeof(struct fwd_init_arguments), RTE_CACHE_LINE_SIZE, socket_id);
	if (unlikely(init_arguments == nullptr))
		rte_exit(EXIT_FAILURE, "Error during allocation memory for the initialization arguments\n");

	init_arguments->src_port.id = src_port_id;
	init_arguments->dst_port.id = dst_port_id;
	int result = rte_eth_macaddr_get(dst_port_id, &init_arguments->src_port.mac);
	if (unlikely(result != 0))
		rte_exit(
			EXIT_FAILURE, 
			"Error during getting the MAC address of the port with ID %" PRIu16 ": %s\n", 
			dst_port_id, 
			fwd_strerror(result));

	rte_ether_addr_copy(dst_mac, &init_arguments->dst_port.mac);
	init_arguments->tsc_hz = rte_get_tsc_hz();
	if (unlikely(timespec_get(&init_arguments->time_base, TIME_UTC) != TIME_UTC))
		rte_exit(EXIT_FAILURE, "Error during getting the current UTC time\n");

	init_arguments->timestamp_base_tsc = rte_rdtsc();
	return init_arguments;
}

void fwd_init_free_init_arguments(struct fwd_init_arguments* init_arguments) {
	if (init_arguments != nullptr)
		rte_free(init_arguments);
}

struct fwd_global_config* fwd_init_create_global_config(
	const struct fwd_init_config* init_config, const struct fwd_init_arguments* init_arguments) {
	assert(init_config != nullptr);
	assert(init_arguments != nullptr);

	struct fwd_global_config* global_config = rte_zmalloc_socket(
		"global_config", sizeof(struct fwd_global_config), RTE_CACHE_LINE_SIZE, (int)init_config->numa_node_id);
	if (unlikely(global_config == nullptr))
		rte_exit(EXIT_FAILURE, "Error during allocation memory for the global config\n");

	global_config->tsc_hz = init_arguments->tsc_hz;
	global_config->timestamp_base_tsc = init_arguments->timestamp_base_tsc;
	global_config->time_base = &init_arguments->time_base;
	global_config->flow_idle_timeout_tsc = init_config->flow_idle_timeout_s * init_arguments->tsc_hz;
	global_config->flow_tracking_timeout_tsc = 
		init_config->flow_tracking_interval_ms * init_arguments->tsc_hz / MS_PER_S;
	global_config->src_mac = &init_arguments->src_port.mac;
	global_config->dst_mac = &init_arguments->dst_port.mac;
	global_config->src_port_id = init_arguments->src_port.id;
	global_config->dst_port_id = init_arguments->dst_port.id;
	global_config->flow_storage_overflow_mode = init_config->flow_storage_overflow_mode;

	return global_config;
}

void fwd_init_free_global_config(struct fwd_global_config* global_config) {
	if (global_config != nullptr)
		rte_free(global_config);
}

struct fwd_forward_lcore_config* fwd_init_create_forward_lcore_config(
	const struct fwd_init_config* init_config, 
	const struct fwd_global_config* global_config, 
	unsigned int lcore_id, 
	uint16_t queue_id) {
	assert(init_config != nullptr);
	assert(global_config != nullptr);

	int socket_id = (int)init_config->numa_node_id;
	char name[28];
	snprintf(name, sizeof(name), "forward_config_%u", lcore_id);
	struct fwd_forward_lcore_config* forward_lcore_config = rte_zmalloc_socket(
		name, sizeof(struct fwd_forward_lcore_config), RTE_CACHE_LINE_SIZE, socket_id);
	if (unlikely(forward_lcore_config == nullptr))
		rte_exit(EXIT_FAILURE, "Error during allocation memory for the forward lcore config with ID %u\n", lcore_id);

	forward_lcore_config->global_config = global_config;
	forward_lcore_config->lcore_id = lcore_id;
	forward_lcore_config->src_queue_id = queue_id;
	forward_lcore_config->dst_queue_id = queue_id;
	forward_lcore_config->update_bus = fwd_update_bus_create(FWD_INIT_UPDATE_BUS_CAPACITY, socket_id, queue_id);
	if (unlikely(forward_lcore_config->update_bus == nullptr))
		rte_exit(
			EXIT_FAILURE, 
			"Error during creating the update bus for the lcore with ID %u: %s\n", 
			lcore_id, 
			fwd_strerror(rte_errno));

	forward_lcore_config->flow_storage = fwd_flow_storage_create(
		init_config->ipv4_flow_storage_capacity, 
		init_config->ipv6_flow_storage_capacity, 
		global_config->timestamp_base_tsc, 
		init_config->flow_storage_overflow_mode == FWD_OVERFLOW_MODE_REMOVE_OLDEST, 
		socket_id, 
		queue_id);

	if (unlikely(forward_lcore_config->flow_storage == nullptr))
		rte_exit(
			EXIT_FAILURE, 
			"Error during creating the flow storage for the lcore with ID %u: %s\n", 
			lcore_id, 
			fwd_strerror(rte_errno));

	forward_lcore_config->flow_tracking_log = __fwd_init_open_log_file(
		init_config->statistics_directory, FWD_INIT_FLOW_LOG_NAME, FWD_INIT_LOG_EXTENSION, lcore_id);
	assert(forward_lcore_config->flow_tracking_log != nullptr);

	atomic_store_explicit(&forward_lcore_config->forward_completed, false, memory_order_relaxed);
	atomic_store_explicit(&forward_lcore_config->track_completed, false, memory_order_relaxed);
	atomic_store_explicit(&forward_lcore_config->invalid_packet_count, 0, memory_order_relaxed);
	atomic_store_explicit(&forward_lcore_config->dropped_packet_count, 0, memory_order_relaxed);
	atomic_store_explicit(&forward_lcore_config->not_tracked_packet_count, 0, memory_order_relaxed);
	atomic_store_explicit(&forward_lcore_config->lost_packet_count, 0, memory_order_relaxed);
	atomic_store_explicit(&forward_lcore_config->dropped_rx_flow_count, 0, memory_order_relaxed);
	atomic_store_explicit(&forward_lcore_config->dropped_tx_flow_count, 0, memory_order_relaxed);
	atomic_store_explicit(&forward_lcore_config->overflow_flow_storage_count, 0, memory_order_relaxed);
	atomic_store_explicit(&forward_lcore_config->missed_tracking_count, 0, memory_order_relaxed);
	forward_lcore_config->flow_storage_last_version_timestamp = global_config->timestamp_base_tsc;
	forward_lcore_config->missed_tracking_counted = false;

	return forward_lcore_config;
}

void fwd_init_free_forward_lcore_config(struct fwd_forward_lcore_config* forward_lcore_config) {
	if (forward_lcore_config == nullptr)
		return;

	if (forward_lcore_config->flow_tracking_log != nullptr)
		fclose(forward_lcore_config->flow_tracking_log);

	if (forward_lcore_config->flow_storage != nullptr)
		fwd_flow_storage_free(forward_lcore_config->flow_storage);

	if (forward_lcore_config->update_bus != nullptr)
		fwd_update_bus_free(forward_lcore_config->update_bus);

	rte_free(forward_lcore_config);
}

struct fwd_track_lcore_config* fwd_init_create_track_lcore_config(
	const struct fwd_init_config* init_config, 
	const struct fwd_global_config* global_config, 
	struct fwd_forward_lcore_config* const* forward_lcore_configs, 
	unsigned int lcore_id, 
	uint32_t number) {
	assert(init_config != nullptr);
	assert(global_config != nullptr);
	assert(forward_lcore_configs != nullptr);

	int socket_id = (int)init_config->numa_node_id;
	char name[28];
	snprintf(name, sizeof(name), "track_config_%u", lcore_id);
	struct fwd_track_lcore_config* track_lcore_config = rte_zmalloc_socket(
		name, sizeof(struct fwd_track_lcore_config), RTE_CACHE_LINE_SIZE, socket_id);
	if (unlikely(track_lcore_config == nullptr))
		rte_exit(EXIT_FAILURE, "Error during allocation memory for the track lcore config with ID %u\n", lcore_id);

	track_lcore_config->global_config = global_config;
	track_lcore_config->lcore_id = lcore_id;
	track_lcore_config->forward_lcores = __fwd_init_create_forward_lcore_list(
		forward_lcore_configs, 
		init_config->forward_lcore_count, 
		init_config->track_lcore_count, 
		lcore_id,
		number, 
		socket_id, 
		&track_lcore_config->forward_lcore_count);

	assert(track_lcore_config->forward_lcores != nullptr);

	return track_lcore_config;
}

void fwd_init_free_track_lcore_config(struct fwd_track_lcore_config* track_lcore_config) {
	if (track_lcore_config == nullptr)
		return;

	if (track_lcore_config->forward_lcores != nullptr)
		rte_free(track_lcore_config->forward_lcores);

	rte_free(track_lcore_config);
}

struct fwd_io_lcore_config* fwd_init_create_io_lcore_config(
	const struct fwd_init_config* init_config, 
	const struct fwd_global_config* global_config, 
	struct fwd_forward_lcore_config* const* forward_lcore_configs, 
	unsigned int lcore_id, 
	uint32_t number) {
	assert(init_config != nullptr);
	assert(global_config != nullptr);
	assert(forward_lcore_configs != nullptr);

	int socket_id = (int)init_config->numa_node_id;
	char name[28];
	snprintf(name, sizeof(name), "io_config_%u", lcore_id);
	struct fwd_io_lcore_config* io_lcore_config = rte_zmalloc_socket(
		name, sizeof(struct fwd_io_lcore_config), RTE_CACHE_LINE_SIZE, socket_id);
	if (unlikely(io_lcore_config == nullptr))
		rte_exit(EXIT_FAILURE, "Error during allocation memory for the IO lcore config with ID %u\n", lcore_id);

	io_lcore_config->global_config = global_config;
	io_lcore_config->lcore_id = lcore_id;
	io_lcore_config->forward_lcores = __fwd_init_create_forward_lcore_list(
		forward_lcore_configs, 
		init_config->forward_lcore_count, 
		init_config->io_lcore_count, 
		lcore_id,
		number, 
		socket_id, 
		&io_lcore_config->forward_lcore_count);

	assert(io_lcore_config->forward_lcores != nullptr);

	io_lcore_config->lcore_counters_log = __fwd_init_open_log_file(
		init_config->statistics_directory, FWD_INIT_COUNTER_LOG_NAME, FWD_INIT_LOG_EXTENSION, lcore_id);
	assert(io_lcore_config->lcore_counters_log != nullptr);

	return io_lcore_config;
}

void fwd_init_free_io_lcore_config(struct fwd_io_lcore_config* io_lcore_config) {
	if (io_lcore_config == nullptr)
		return;

	if (io_lcore_config->lcore_counters_log != nullptr)
		fclose(io_lcore_config->lcore_counters_log);

	if (io_lcore_config->forward_lcores != nullptr)
		rte_free(io_lcore_config->forward_lcores);

	rte_free(io_lcore_config);
}