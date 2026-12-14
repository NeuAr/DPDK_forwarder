#include <assert.h>
#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <net/if.h>
#include <sched.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <rte_branch_prediction.h>
#include <rte_common.h>
#include <rte_config.h>
#include <rte_eal.h>
#include <rte_errno.h>
#include <rte_pci.h>

#include "fwd_common.h"
#include "fwd_eal.h"
#include "fwd_errno.h"
#include "fwd_init.h"

constexpr uint32_t FWD_EAL_CPU_LIST_BUFFER_SIZE = 4096;
constexpr char FWD_EAL_NUMA_NODE_CPU_LIST_PATH_FORMAT[] = "/sys/devices/system/node/node%u/cpulist";
constexpr char FWD_EAL_ONLINE_CPU_LIST_PATH[] = "/sys/devices/system/cpu/online";
constexpr char FWD_EAL_THREAD_SIBLINGS_PATH_FORMAT[] = "/sys/devices/system/cpu/cpu%d/topology/thread_siblings_list";
constexpr char FWD_EAL_INTERFACE_DEVICE_PATH_FORMAT[] = "/sys/class/net/%s/device";
constexpr size_t FWD_EAL_PCI_ADDRESS_SIZE = 32;
constexpr char FWD_EAL_CURRENT_DIRECTORY[] = ".";
constexpr char FWD_EAL_PCAP_EXTENSION[] = ".pcap";
constexpr char FWD_EAL_PCAP_SRC_PORT_NAME[] = "net_pcapsrc";
constexpr char FWD_EAL_PCAP_DST_PORT_NAME[] = "net_pcapdst";
constexpr char FWD_EAL_PCAP_RX_OPTION[] = "rx_pcap";
constexpr char FWD_EAL_PCAP_TX_OPTION[] = "tx_pcap";
constexpr uint32_t FWD_EAL_PCAP_MODE_MAXIMUM_FORWARD_LCORE_COUNT = 16;
constexpr char FWD_EAL_AF_PACKET_SRC_PORT_NAME[] = "net_af_packetsrc";
constexpr char FWD_EAL_AF_PACKET_DST_PORT_NAME[] = "net_af_packetdst";
constexpr char FWD_EAL_AF_PACKET_INTERFACE_OPTION[] = "iface";
constexpr char FWD_EAL_AF_PACKET_QUEUE_PAIR_OPTION[] = "qpairs";
constexpr uint32_t FWD_EAL_AF_PACKET_MODE_MAXIMUM_FORWARD_LCORE_COUNT = 16;
constexpr uint32_t FWD_EAL_UINT32_T_MAXIMUM_DIGITS_COUNT = 10;
constexpr char FWD_EAL_LCORE_LIST_ARGUMENT_NAME[] = "-l";
constexpr char FWD_EAL_MAIN_LCORE_ARGUMENT_NAME[] = "--main-lcore";
constexpr char FWD_EAL_VDEV_ARGUMENT_NAME[] = "--vdev";
constexpr char FWD_EAL_NO_PCI_ARGUMENT_NAME[] = "--no-pci";
constexpr char FWD_EAL_PCI_ALLOW_ARGUMENT_NAME[] = "-a";
constexpr char FWD_EAL_IN_MEMORY_ARGUMENT_NAME[] = "--in-memory";
constexpr uint32_t FWD_EAL_ARGUMENT_TOTAL_COUNT = 9;
constexpr uint32_t FWD_EAL_ARGUMENT_PCAP_MODE_TOTAL_COUNT = 10;
constexpr uint32_t FWD_EAL_ARGUMENT_AF_PACKET_MODE_TOTAL_COUNT = 10;

struct fwd_eal_pcap_file {
	char* path;
	char* name;
};

static void __fwd_eal_read_cpu_mask(const char* cpu_list_file_path, cpu_set_t* cpu_mask) {
	assert(cpu_list_file_path != nullptr);
	assert(cpu_mask != nullptr);

	char buffer[FWD_EAL_CPU_LIST_BUFFER_SIZE];
	FILE* cpu_list_file = fopen(cpu_list_file_path, "r");
	if (unlikely(cpu_list_file == nullptr))
		rte_exit(
			EXIT_FAILURE, "Error during opening the CPU list file (%s): %s\n", cpu_list_file_path, strerror(errno));

	const char* read_line = fgets(buffer, sizeof(buffer), cpu_list_file);
	fclose(cpu_list_file);
	if (unlikely(read_line == nullptr))
		rte_exit(EXIT_FAILURE, "Error during reading the CPU list file (%s)\n", cpu_list_file_path);

	buffer[strcspn(buffer, "\n")] = '\0';
	CPU_ZERO(cpu_mask);
	const char* current = buffer;
	while (*current != '\0') {
		char* end_symbol = nullptr;
		unsigned long start_range = strtoul(current, &end_symbol, 10);
		unsigned long end_range = start_range;
		bool valid_range = end_symbol != current;
		if (valid_range && *end_symbol == '-') {
			current = end_symbol + 1;
			end_range = strtoul(current, &end_symbol, 10);
			valid_range = end_symbol != current && end_range >= start_range;
		}

		valid_range = valid_range && end_range < CPU_SETSIZE && (*end_symbol == ',' || *end_symbol == '\0');
		if (unlikely(!valid_range))
			rte_exit(EXIT_FAILURE, "Error during parsing CPU list (%s) in the file (%s)\n", buffer, cpu_list_file_path);

		for (unsigned long cpu = start_range; cpu <= end_range; ++cpu)
			CPU_SET(cpu, cpu_mask);

		current = (*end_symbol == ',') ? end_symbol + 1 : end_symbol;
	}
}

static uint32_t __fwd_eal_get_cpu_list(uint32_t node_id, uint32_t count, uint32_t* cpu_list, bool physical_only) {
	assert(cpu_list != nullptr);

	char cpu_list_file_path[PATH_MAX];
	snprintf(cpu_list_file_path, PATH_MAX, FWD_EAL_NUMA_NODE_CPU_LIST_PATH_FORMAT, node_id);
	if (unlikely(access(cpu_list_file_path, R_OK) != 0)) {
		if (node_id != 0 || errno != ENOENT)
			rte_exit(EXIT_FAILURE, "NUMA node with ID %" PRIu32 " isn't available: %s\n", node_id, strerror(errno));

		snprintf(cpu_list_file_path, PATH_MAX, "%s", FWD_EAL_ONLINE_CPU_LIST_PATH);
	}

	cpu_set_t available_cpu_mask;
	__fwd_eal_read_cpu_mask(cpu_list_file_path, &available_cpu_mask);
	cpu_set_t allowed_cpu_mask;
	if (unlikely(sched_getaffinity(0, sizeof(allowed_cpu_mask), &allowed_cpu_mask) != 0))
		rte_exit(EXIT_FAILURE, "Error during getting the allowed cpu mask: %s\n", strerror(errno));

	CPU_AND(&available_cpu_mask, &available_cpu_mask, &allowed_cpu_mask);
	uint32_t cpu_count = 0;
	int cpu_limit = RTE_MIN(CPU_SETSIZE, RTE_MAX_LCORE);
	for (int cpu_id = 0; cpu_id < cpu_limit && cpu_count < count; ++cpu_id) {
		if (!CPU_ISSET(cpu_id, &available_cpu_mask))
			continue;

		if (physical_only) {
			snprintf(cpu_list_file_path, PATH_MAX, FWD_EAL_THREAD_SIBLINGS_PATH_FORMAT, cpu_id);
			cpu_set_t sibling_cpu_mask;
			__fwd_eal_read_cpu_mask(cpu_list_file_path, &sibling_cpu_mask);
			for (int sibling_cpu_id = cpu_id + 1; sibling_cpu_id < CPU_SETSIZE; ++sibling_cpu_id) {
				if (CPU_ISSET(sibling_cpu_id, &sibling_cpu_mask))
					CPU_CLR(sibling_cpu_id, &available_cpu_mask);
			}
		}

		cpu_list[cpu_count] = (uint32_t)cpu_id;
		++cpu_count;
	}

	return cpu_count;
}

static void __fwd_eal_build_cpu_list_argument(
	const uint32_t* cpu_list, uint32_t cpu_count, char* cpu_list_argument, size_t cpu_list_argument_size) {
	assert(cpu_list != nullptr);
	assert(cpu_count > 0);
	assert(cpu_list_argument != nullptr);
	assert(cpu_list_argument_size > 0);

	size_t cpu_list_argument_length = 0;
	for (uint32_t current = 0; current < cpu_count; ++current) {
		const char* separator = (current == 0) ? "" : ",";
		size_t remaining_size = cpu_list_argument_size - cpu_list_argument_length;
		char* current_position = cpu_list_argument + cpu_list_argument_length;
		int written_count = snprintf(current_position, remaining_size, "%s%" PRIu32, separator, cpu_list[current]);
		if (unlikely(written_count < 0 || (size_t)written_count >= remaining_size))
			rte_exit(EXIT_FAILURE, "CPU list length is more than the maximum length %zu\n", cpu_list_argument_size - 1);

		cpu_list_argument_length += (size_t)written_count;
	}
}

static bool __fwd_eal_check_pci_address(const char* data) {
	assert(data != nullptr);

	unsigned int domain;
	unsigned int bus;
	unsigned int device;
	unsigned int function;
	int count = 0;
	int result = sscanf(data, "%4x:%2x:%2x.%1x%n", &domain, &bus, &device, &function, &count);
	return result == 4 && data[count] == '\0';
}

static void __fwd_eal_check_interface_name(const char* interface_name) {
	assert(interface_name != nullptr);

	size_t interface_name_length = strlen(interface_name);
	if (unlikely(interface_name_length >= IF_NAMESIZE))
		rte_exit(
			EXIT_FAILURE, 
			"Interface name (%s) length %zu is more than the maximum length %d\n", 
			interface_name, 
			interface_name_length,
			IF_NAMESIZE - 1);

	if (unlikely(if_nametoindex(interface_name) == 0))
		rte_exit(EXIT_FAILURE, "Interface (%s) hasn't been found: %s\n", interface_name, strerror(errno));

	if (unlikely(strchr(interface_name, ',') != nullptr))
		rte_exit(EXIT_FAILURE, "Interface name (%s) contains the unsupported symbol (,)\n", interface_name);
}

static void __fwd_eal_get_interface_pci_address(const char* interface_name, char* pci_address) {
	assert(interface_name != nullptr);
	assert(pci_address != nullptr);

	__fwd_eal_check_interface_name(interface_name);
	char link_path[PATH_MAX];
	snprintf(link_path, PATH_MAX, FWD_EAL_INTERFACE_DEVICE_PATH_FORMAT, interface_name);
	char device_path[PATH_MAX];
	if (unlikely(realpath(link_path, device_path) == nullptr))
		rte_exit(EXIT_FAILURE, "Interface (%s) hasn't device: %s\n", interface_name, strerror(errno));

	char* slash_symbol = nullptr;
	while ((slash_symbol = strrchr(device_path, '/')) != nullptr) {
		if (__fwd_eal_check_pci_address(slash_symbol + 1)) {
			snprintf(pci_address, FWD_EAL_PCI_ADDRESS_SIZE, "%s", slash_symbol + 1);
			return;
		}

		*slash_symbol = '\0';
	}

	rte_exit(EXIT_FAILURE, "Interface (%s) isn't backed by a PCI device\n", interface_name);
}

static void __fwd_eal_normalize_pci_address(const char* config_address, char* pci_address) {
	assert(config_address != nullptr);
	assert(pci_address != nullptr);

	struct rte_pci_addr parsed_address;
	if (unlikely(rte_pci_addr_parse(config_address, &parsed_address) != 0))
		rte_exit(EXIT_FAILURE, "Error during parsing the PCI address (%s)\n", config_address);

	rte_pci_device_name(&parsed_address, pci_address, FWD_EAL_PCI_ADDRESS_SIZE);
}

static void __fwd_eal_parse_pcap_path(const char* pcap_base_path, struct fwd_eal_pcap_file* pcap_file) {
	assert(pcap_base_path != nullptr);
	assert(pcap_file != nullptr);
	assert(pcap_file->path != nullptr);
	assert(pcap_file->name != nullptr);

	constexpr size_t pcap_extension_length = sizeof(FWD_EAL_PCAP_EXTENSION) - 1;
	size_t pcap_base_path_length = strnlen(pcap_base_path, PATH_MAX);
	if (unlikely(pcap_base_path_length <= pcap_extension_length || pcap_base_path_length >= PATH_MAX))
		rte_exit(
			EXIT_FAILURE, 
			"Pcap path length %zu isn't in the range %zu-%d (%s)\n", 
			pcap_base_path_length, 
			pcap_extension_length + 1, 
			PATH_MAX - 1, 
			pcap_base_path);

	for (size_t current = 0; current < pcap_base_path_length; ++current) {
		unsigned char current_symbol = (unsigned char)pcap_base_path[current];
		if (current_symbol == ',' || isspace(current_symbol) || iscntrl(current_symbol))
			rte_exit(
				EXIT_FAILURE, 
				"Pcap path (%s) contains an unsupported symbol at the position %zu\n", 
				pcap_base_path, 
				current);
	}

	const char* pcap_extension = pcap_base_path + pcap_base_path_length - pcap_extension_length;
	if (unlikely(strcmp(pcap_extension, FWD_EAL_PCAP_EXTENSION) != 0 || pcap_extension[-1] == '/'))
		rte_exit(
			EXIT_FAILURE, 
			"Pcap path (%s) isn't a file name with the %s extension\n", 
			pcap_base_path, 
			FWD_EAL_PCAP_EXTENSION);

	const char* last_slash = strrchr(pcap_base_path, '/');
	const char* file_name = (last_slash != nullptr) ? last_slash + 1 : pcap_base_path;
	size_t name_length = strlen(file_name) - pcap_extension_length;
	assert(name_length > 0);
	assert(name_length < PATH_MAX);

	char directory_path[PATH_MAX];
	if (last_slash != nullptr)
		snprintf(directory_path, PATH_MAX, "%.*s", (int)(file_name - pcap_base_path), pcap_base_path);
	else
		snprintf(directory_path, PATH_MAX, "%s", FWD_EAL_CURRENT_DIRECTORY);

	if (unlikely(realpath(directory_path, pcap_file->path) == nullptr))
		rte_exit(EXIT_FAILURE, "Pcap path directory (%s) isn't available: %s\n", pcap_base_path, strerror(errno));

	size_t path_length = strlen(pcap_file->path);
	if (pcap_file->path[path_length - 1] != '/') {
		if (unlikely(path_length + 1 >= PATH_MAX))
			rte_exit(
				EXIT_FAILURE, 
				"Absolute path length %zu of the pcap directory (%s) is more than the maximum length %d\n", 
				path_length + 1,
				pcap_base_path, 
				PATH_MAX);

		pcap_file->path[path_length] = '/';
		pcap_file->path[path_length + 1] = '\0';
	}

	memcpy(pcap_file->name, file_name, name_length);
	pcap_file->name[name_length] = '\0';
}

static void __fwd_eal_build_pcap_vdev(
	const char* pcap_port_name, 
	const char* pcap_option, 
	const struct fwd_eal_pcap_file* pcap_file, 
	uint32_t queue_count, 
	bool check_readable, 
	char* pcap_vdev, 
	size_t pcap_vdev_size) {
	assert(pcap_port_name != nullptr);
	assert(pcap_option != nullptr);
	assert(pcap_file != nullptr);
	assert(pcap_file->path != nullptr);
	assert(pcap_file->name != nullptr);
	assert(queue_count > 0);
	assert(pcap_vdev != nullptr);
	assert(pcap_vdev_size > 0);

	int written_count = snprintf(pcap_vdev, pcap_vdev_size, "%s", pcap_port_name);
	if (unlikely(written_count < 0 || (size_t)written_count >= pcap_vdev_size))
		rte_exit(
			EXIT_FAILURE, 
			"Pcap port name (%s) length %d is more than the maximum length %zu\n", 
			pcap_port_name,
			written_count, 
			pcap_vdev_size - 1);

	size_t vdev_length = (size_t)written_count;
	char pcap_queue_path[PATH_MAX];
	for (uint32_t queue_id = 0; queue_id < queue_count; ++queue_id) {
		written_count = snprintf(
			pcap_queue_path, 
			PATH_MAX, 
			"%s%s_%" PRIu32 "%s", 
			pcap_file->path, 
			pcap_file->name, 
			queue_id, 
			FWD_EAL_PCAP_EXTENSION);

		if (unlikely(written_count < 0 || (size_t)written_count >= PATH_MAX))
			rte_exit(
				EXIT_FAILURE, 
				"Pcap file path length %d for the queue %" PRIu32 " is more than the maximum length %d (%s)\n", 
				written_count, 
				queue_id, 
				PATH_MAX - 1,
				pcap_port_name);

		if (check_readable) {
			if (unlikely(!fwd_common_check_readable_file(pcap_queue_path)))
				rte_exit(
					EXIT_FAILURE, 
					"Pcap queue file (%s) isn't available: %s\n", 
					pcap_queue_path, 
					fwd_strerror(rte_errno));
		}

		size_t remaining_size = pcap_vdev_size - vdev_length;
		written_count = snprintf(pcap_vdev + vdev_length, remaining_size, ",%s=%s", pcap_option, pcap_queue_path);
		if (unlikely(written_count < 0 || (size_t)written_count >= remaining_size))
			rte_exit(
				EXIT_FAILURE, 
				"Pcap vdev length for the port name (%s) is more than the maximum length %zu\n", 
				pcap_port_name, 
				pcap_vdev_size - 1);

		vdev_length += (size_t)written_count;
	}
}

static char* __fwd_eal_create_pcap_vdev(
	const char* pcap_port_name, 
	const char* pcap_option, 
	const struct fwd_eal_pcap_file* pcap_file, 
	uint32_t queue_count, 
	bool check_readable) {
	assert(pcap_port_name != nullptr);
	assert(pcap_option != nullptr);
	assert(pcap_file != nullptr);
	assert(queue_count > 0);

	size_t pcap_vdev_queue_memory_size = strlen(pcap_option) + sizeof((char)'=') + PATH_MAX + sizeof((char)',');
	size_t pcap_vdev_memory_size = 
		strlen(pcap_port_name) + sizeof((char)',') + pcap_vdev_queue_memory_size * queue_count + sizeof((char)'\0');
	char* pcap_vdev = malloc(pcap_vdev_memory_size);
	if (unlikely(pcap_vdev == nullptr))
		rte_exit(EXIT_FAILURE, "Error during allocation memory for the EAL arguments\n");

	__fwd_eal_build_pcap_vdev(
		pcap_port_name, pcap_option, pcap_file, queue_count, check_readable, pcap_vdev, pcap_vdev_memory_size);

	return pcap_vdev;
}

static char* __fwd_eal_create_af_packet_vdev(
	const char* af_packet_port_name, const char* interface_name, uint32_t queue_count) {
	assert(af_packet_port_name != nullptr);
	assert(interface_name != nullptr);
	assert(queue_count > 0);

	int vdev_length = snprintf(
		nullptr, 
		0, 
		"%s,%s=%s,%s=%" PRIu32, 
		af_packet_port_name, 
		FWD_EAL_AF_PACKET_INTERFACE_OPTION, 
		interface_name, 
		FWD_EAL_AF_PACKET_QUEUE_PAIR_OPTION, 
		queue_count);

	if (unlikely(vdev_length < 0))
		rte_exit(
			EXIT_FAILURE, 
			"Error during building the AF_PACKET virtual device for the port name (%s)\n", 
			af_packet_port_name);

	size_t af_packet_vdev_memory_size = (size_t)vdev_length + sizeof((char)'\0');
	char* af_packet_vdev = malloc(af_packet_vdev_memory_size);
	if (unlikely(af_packet_vdev == nullptr))
		rte_exit(EXIT_FAILURE, "Error during allocation memory for the EAL arguments\n");

	snprintf(
		af_packet_vdev, 
		af_packet_vdev_memory_size, 
		"%s,%s=%s,%s=%" PRIu32, 
		af_packet_port_name, 
		FWD_EAL_AF_PACKET_INTERFACE_OPTION, 
		interface_name, 
		FWD_EAL_AF_PACKET_QUEUE_PAIR_OPTION, 
		queue_count);

	return af_packet_vdev;
}

struct fwd_eal_port_names* fwd_eal_create_port_names(const struct fwd_init_config* init_config) {
	assert(init_config != nullptr);

	struct fwd_eal_port_names* port_names = malloc(sizeof(struct fwd_eal_port_names));
	if (port_names == nullptr)
		rte_exit(EXIT_FAILURE, "Error during allocation memory for the EAL port names\n");

	if (likely(init_config->network_mode == FWD_NETWORK_MODE_INTERFACE || 
		init_config->network_mode == FWD_NETWORK_MODE_PCI)) {
		port_names->src = malloc(FWD_EAL_PCI_ADDRESS_SIZE);
		port_names->dst = malloc(FWD_EAL_PCI_ADDRESS_SIZE);
		if (unlikely(port_names->src == nullptr || port_names->dst == nullptr))
			rte_exit(EXIT_FAILURE, "Error during allocation memory for the EAL port names\n");

		if (init_config->network_mode == FWD_NETWORK_MODE_PCI) {
			__fwd_eal_normalize_pci_address(init_config->rx_source, port_names->src);
			__fwd_eal_normalize_pci_address(init_config->tx_destination, port_names->dst);
		}
		else {
			__fwd_eal_get_interface_pci_address(init_config->rx_source, port_names->src);
			__fwd_eal_get_interface_pci_address(init_config->tx_destination, port_names->dst);
		}

		if (unlikely(strcmp(port_names->src, port_names->dst) == 0))
			rte_exit(EXIT_FAILURE, "RX source and TX destination point to the same device (%s)\n", port_names->src);
	}
	else if (init_config->network_mode == FWD_NETWORK_MODE_PCAP) {
		port_names->src = strdup(FWD_EAL_PCAP_SRC_PORT_NAME);
		port_names->dst = strdup(FWD_EAL_PCAP_DST_PORT_NAME);
		if (unlikely(port_names->src == nullptr || port_names->dst == nullptr))
			rte_exit(EXIT_FAILURE, "Error during allocation memory for the EAL port names\n");
	}
	else if (init_config->network_mode == FWD_NETWORK_MODE_AF_PACKET) {
		port_names->src = strdup(FWD_EAL_AF_PACKET_SRC_PORT_NAME);
		port_names->dst = strdup(FWD_EAL_AF_PACKET_DST_PORT_NAME);
		if (unlikely(port_names->src == nullptr || port_names->dst == nullptr))
			rte_exit(EXIT_FAILURE, "Error during allocation memory for the EAL port names\n");
	}
	else {
		rte_exit(EXIT_FAILURE, "Unknown network mode %d\n", (int)init_config->network_mode);
	}

	return port_names;
}

void fwd_eal_free_port_names(struct fwd_eal_port_names* port_names) {
	if (port_names == nullptr)
		return;

	if (port_names->src != nullptr)
		free(port_names->src);

	if (port_names->dst != nullptr)
		free(port_names->dst);

	free(port_names);
}

struct fwd_eal_arguments* fwd_eal_create_argument_list(
	const struct fwd_init_config* init_config, const struct fwd_eal_port_names* port_names, const char* program_name) {
	assert(init_config != nullptr);
	assert(port_names != nullptr);
	assert(port_names->src != nullptr);
	assert(port_names->dst != nullptr);
	assert(program_name != nullptr);

	struct fwd_eal_arguments* eal_arguments = malloc(sizeof(struct fwd_eal_arguments));
	if (unlikely(eal_arguments == nullptr))
		rte_exit(EXIT_FAILURE, "Error during allocation memory for the EAL arguments\n");

	eal_arguments->count = 0;
	uint32_t eal_argument_total_count = FWD_EAL_ARGUMENT_TOTAL_COUNT;
	if (unlikely(init_config->network_mode == FWD_NETWORK_MODE_PCAP))
		eal_argument_total_count = FWD_EAL_ARGUMENT_PCAP_MODE_TOTAL_COUNT;
	else if (unlikely(init_config->network_mode == FWD_NETWORK_MODE_AF_PACKET))
		eal_argument_total_count = FWD_EAL_ARGUMENT_AF_PACKET_MODE_TOTAL_COUNT;

	if (init_config->private_hugepages)
		++eal_argument_total_count;

	eal_arguments->list = malloc(eal_argument_total_count * sizeof(char*));
	if (unlikely(eal_arguments->list == nullptr))
		rte_exit(EXIT_FAILURE, "Error during allocation memory for the EAL arguments\n");

	eal_arguments->list[eal_arguments->count] = strdup(program_name);
	++eal_arguments->count;
	eal_arguments->list[eal_arguments->count] = strdup(FWD_EAL_LCORE_LIST_ARGUMENT_NAME);
	++eal_arguments->count;
	uint32_t total_lcore_count = 
		init_config->forward_lcore_count + init_config->track_lcore_count + init_config->io_lcore_count + 1;
	uint32_t cpu_list[RTE_MAX_LCORE];
	uint32_t cpu_count = __fwd_eal_get_cpu_list(
		init_config->numa_node_id, total_lcore_count, cpu_list, init_config->physical_cores_only);
	if (unlikely(total_lcore_count != cpu_count))
		rte_exit(
			EXIT_FAILURE, 
			"Total lcore count %" PRIu32 " is more than available CPU %" PRIu32 
			" on the NUMA node with ID %" PRIu32 "\n", 
			total_lcore_count, 
			cpu_count,
			init_config->numa_node_id);

	size_t lcore_list_argument_memory_size = 
		total_lcore_count * (FWD_EAL_UINT32_T_MAXIMUM_DIGITS_COUNT + sizeof((char)',')) + sizeof((char)'\0');
	eal_arguments->list[eal_arguments->count] = malloc(lcore_list_argument_memory_size);
	if (unlikely(eal_arguments->list[eal_arguments->count] == nullptr))
		rte_exit(EXIT_FAILURE, "Error during allocation memory for the EAL arguments\n");

	__fwd_eal_build_cpu_list_argument(
		cpu_list, total_lcore_count, eal_arguments->list[eal_arguments->count], lcore_list_argument_memory_size);
	++eal_arguments->count;
	eal_arguments->list[eal_arguments->count] = strdup(FWD_EAL_MAIN_LCORE_ARGUMENT_NAME);
	++eal_arguments->count;
	eal_arguments->list[eal_arguments->count] = malloc(FWD_EAL_UINT32_T_MAXIMUM_DIGITS_COUNT + sizeof((char)'\0'));
	if (unlikely(eal_arguments->list[eal_arguments->count] == nullptr))
		rte_exit(EXIT_FAILURE, "Error during allocation memory for the EAL arguments\n");

	[[maybe_unused]] int written_count = snprintf(
		eal_arguments->list[eal_arguments->count], 
		FWD_EAL_UINT32_T_MAXIMUM_DIGITS_COUNT + sizeof((char)'\0'), 
		"%" PRIu32, 
		cpu_list[0]);

	assert((size_t)written_count <= FWD_EAL_UINT32_T_MAXIMUM_DIGITS_COUNT);

	++eal_arguments->count;
	if (likely(init_config->network_mode == FWD_NETWORK_MODE_INTERFACE || 
		init_config->network_mode == FWD_NETWORK_MODE_PCI)) {
		eal_arguments->list[eal_arguments->count] = strdup(FWD_EAL_PCI_ALLOW_ARGUMENT_NAME);
		++eal_arguments->count;
		eal_arguments->list[eal_arguments->count] = strdup(port_names->src);
		++eal_arguments->count;
		eal_arguments->list[eal_arguments->count] = strdup(FWD_EAL_PCI_ALLOW_ARGUMENT_NAME);
		++eal_arguments->count;
		eal_arguments->list[eal_arguments->count] = strdup(port_names->dst);
		++eal_arguments->count;
	}
	else if (unlikely(init_config->network_mode == FWD_NETWORK_MODE_PCAP)) {
		if (unlikely(init_config->forward_lcore_count > FWD_EAL_PCAP_MODE_MAXIMUM_FORWARD_LCORE_COUNT))
			rte_exit(
				EXIT_FAILURE, 
				"Forward lcore count %" PRIu32 " is more than the maximum value %" PRIu32 " in the pcap mode\n", 
				init_config->forward_lcore_count, 
				FWD_EAL_PCAP_MODE_MAXIMUM_FORWARD_LCORE_COUNT);

		char src_pcap_file_path[PATH_MAX];
		char src_pcap_file_name[PATH_MAX];
		struct fwd_eal_pcap_file src_pcap_file;
		src_pcap_file.path = src_pcap_file_path;
		src_pcap_file.name = src_pcap_file_name;
		__fwd_eal_parse_pcap_path(init_config->rx_source, &src_pcap_file);
		char dst_pcap_file_path[PATH_MAX];
		char dst_pcap_file_name[PATH_MAX];
		struct fwd_eal_pcap_file dst_pcap_file;
		dst_pcap_file.path = dst_pcap_file_path;
		dst_pcap_file.name = dst_pcap_file_name;
		__fwd_eal_parse_pcap_path(init_config->tx_destination, &dst_pcap_file);
		if (unlikely(strcmp(src_pcap_file.path, dst_pcap_file.path) == 0 && 
			strcmp(src_pcap_file.name, dst_pcap_file.name) == 0))
			rte_exit(
				EXIT_FAILURE, 
				"RX source and TX destination point to the same pcap file (%s)\n", 
				init_config->rx_source);

		if (unlikely(!fwd_common_check_writable_directory(dst_pcap_file.path)))
			rte_exit(
				EXIT_FAILURE, 
				"TX destination pcap directory (%s) isn't a correct directory: %s\n", 
				dst_pcap_file.path, 
				fwd_strerror(rte_errno));

		eal_arguments->list[eal_arguments->count] = strdup(FWD_EAL_NO_PCI_ARGUMENT_NAME);
		++eal_arguments->count;
		eal_arguments->list[eal_arguments->count] = strdup(FWD_EAL_VDEV_ARGUMENT_NAME);
		++eal_arguments->count;
		eal_arguments->list[eal_arguments->count] = __fwd_eal_create_pcap_vdev(
			port_names->src, FWD_EAL_PCAP_RX_OPTION, &src_pcap_file, init_config->forward_lcore_count, true);
		++eal_arguments->count;
		eal_arguments->list[eal_arguments->count] = strdup(FWD_EAL_VDEV_ARGUMENT_NAME);
		++eal_arguments->count;
		eal_arguments->list[eal_arguments->count] = __fwd_eal_create_pcap_vdev(
			port_names->dst, FWD_EAL_PCAP_TX_OPTION, &dst_pcap_file, init_config->forward_lcore_count, false);
		++eal_arguments->count;
	}
	else if (unlikely(init_config->network_mode == FWD_NETWORK_MODE_AF_PACKET)) {
		__fwd_eal_check_interface_name(init_config->rx_source);
		__fwd_eal_check_interface_name(init_config->tx_destination);
		if (unlikely(strcmp(init_config->rx_source, init_config->tx_destination) == 0))
			rte_exit(
				EXIT_FAILURE, "RX source and TX destination point to the same device (%s)\n", init_config->rx_source);

		if (unlikely(init_config->forward_lcore_count > FWD_EAL_AF_PACKET_MODE_MAXIMUM_FORWARD_LCORE_COUNT))
			rte_exit(
				EXIT_FAILURE, 
				"Forward lcore count %" PRIu32 " is more than the maximum value %" PRIu32 " in the af_packet mode\n", 
				init_config->forward_lcore_count, 
				FWD_EAL_AF_PACKET_MODE_MAXIMUM_FORWARD_LCORE_COUNT);

		eal_arguments->list[eal_arguments->count] = strdup(FWD_EAL_NO_PCI_ARGUMENT_NAME);
		++eal_arguments->count;
		eal_arguments->list[eal_arguments->count] = strdup(FWD_EAL_VDEV_ARGUMENT_NAME);
		++eal_arguments->count;
		eal_arguments->list[eal_arguments->count] = __fwd_eal_create_af_packet_vdev(
			port_names->src, init_config->rx_source, init_config->forward_lcore_count);
		++eal_arguments->count;
		eal_arguments->list[eal_arguments->count] = strdup(FWD_EAL_VDEV_ARGUMENT_NAME);
		++eal_arguments->count;
		eal_arguments->list[eal_arguments->count] = __fwd_eal_create_af_packet_vdev(
			port_names->dst, init_config->tx_destination, init_config->forward_lcore_count);
		++eal_arguments->count;
	}
	else {
		rte_exit(EXIT_FAILURE, "Unknown network mode %d\n", (int)init_config->network_mode);
	}

	if (init_config->private_hugepages) {
		eal_arguments->list[eal_arguments->count] = strdup(FWD_EAL_IN_MEMORY_ARGUMENT_NAME);
		++eal_arguments->count;
	}

	assert((uint32_t)eal_arguments->count == eal_argument_total_count);

	for (int current = 0; current < eal_arguments->count; ++current) {
		if (unlikely(eal_arguments->list[current] == nullptr))
			rte_exit(EXIT_FAILURE, "Error during allocation memory for the EAL arguments\n");
	}

	return eal_arguments;
}

void fwd_eal_free_argument_list(struct fwd_eal_arguments* eal_arguments) {
	if (eal_arguments == nullptr)
		return;

	if (eal_arguments->list != nullptr) {
		for (int current = 0; current < eal_arguments->count; ++current) {
			if (eal_arguments->list[current] != nullptr)
				free(eal_arguments->list[current]);
		}

		free(eal_arguments->list);
	}
	
	free(eal_arguments);
}

void fwd_eal_init(const struct fwd_eal_arguments* eal_arguments) {
	assert(eal_arguments != nullptr);

	char** eal_argument_list = malloc((eal_arguments->count + 1) * sizeof(char*));
	if (unlikely(eal_argument_list == nullptr))
		rte_exit(EXIT_FAILURE, "Error during allocation memory for the EAL arguments\n");

	memcpy(eal_argument_list, eal_arguments->list, eal_arguments->count * sizeof(char*));
	eal_argument_list[eal_arguments->count] = nullptr;
	int parsed_count = rte_eal_init(eal_arguments->count, eal_argument_list);
	if (unlikely(parsed_count < 0))
		rte_exit(EXIT_FAILURE, "Error during an initialization of DPDK EAL: %s\n", fwd_strerror(rte_errno));

	if (unlikely(parsed_count != eal_arguments->count - 1))
		rte_exit(
			EXIT_FAILURE, 
			"Not all arguments were parsed during DPDK EAL initialization (%d of %d)\n", 
			parsed_count, 
			eal_arguments->count - 1);

	free(eal_argument_list);
}