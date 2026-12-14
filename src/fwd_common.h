#ifndef FWD_COMMON_H
#define FWD_COMMON_H

#include <assert.h>
#include <stdatomic.h>
#include <stdint.h>

#include <rte_common.h>

enum fwd_overflow_mode : uint8_t {
	FWD_OVERFLOW_MODE_REJECT_NEW = 0,
	FWD_OVERFLOW_MODE_REMOVE_OLDEST = 1
};

enum fwd_network_mode : uint8_t {
	FWD_NETWORK_MODE_INTERFACE = 0,
	FWD_NETWORK_MODE_PCAP = 1,
	FWD_NETWORK_MODE_AF_PACKET = 2,
	FWD_NETWORK_MODE_PCI = 3
};

enum fwd_ip_version : uint8_t {
	FWD_IPV4 = 4,
	FWD_IPV6 = 6
};

bool fwd_common_check_writable_directory(const char* directory_path);
bool fwd_common_check_readable_file(const char* file_path);

static __rte_always_inline void fwd_common_add_counter(_Atomic uint64_t* counter, uint64_t value) {
	assert(counter != nullptr);

	if (value == 0)
		return;

	uint64_t current = atomic_load_explicit(counter, memory_order_relaxed);
	atomic_store_explicit(counter, current + value, memory_order_relaxed);
}

#endif /* FWD_COMMON_H */