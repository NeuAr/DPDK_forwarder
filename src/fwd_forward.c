#include <assert.h>
#include <limits.h>
#include <netinet/in.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef __BMI2__
#include <immintrin.h>
#endif

#include <rte_bitops.h>
#include <rte_branch_prediction.h>
#include <rte_byteorder.h>
#include <rte_common.h>
#include <rte_cycles.h>
#include <rte_ethdev.h>
#include <rte_ether.h>
#include <rte_ip.h>
#include <rte_mbuf.h>
#include <rte_mbuf_core.h>
#include <rte_memcpy.h>
#include <rte_prefetch.h>
#include <rte_tcp.h>
#include <rte_udp.h>

#include "fwd_5tuple.h"
#include "fwd_common.h"
#include "fwd_configuration.h"
#include "fwd_flow.h"
#include "fwd_forward.h"
#include "fwd_log.h"
#include "fwd_update_pool.h"

constexpr uint64_t FWD_FORWARD_FORCE_SEND_INTERVAL_US = 100;
constexpr uint32_t FWD_FORWARD_DIRECT_SEND_THRESHOLD = FWD_FORWARD_BATCH_SIZE / 2;
constexpr uint32_t FWD_FORWARD_SEND_THRESHOLD = FWD_FORWARD_BATCH_SIZE * 3 / 4;
constexpr uint32_t FWD_FORWARD_TX_QUEUE_SIZE = FWD_FORWARD_BATCH_SIZE * 2;
constexpr uint32_t FWD_FORWARD_PREFETCH_OFFSET = FWD_FORWARD_BATCH_SIZE / 2;
constexpr uint32_t FWD_FORWARD_ETHERNET_HEADER_LENGTH = sizeof(struct rte_ether_hdr);
constexpr uint32_t FWD_FORWARD_VLAN_HEADER_LENGTH = sizeof(struct rte_vlan_hdr);
constexpr uint32_t FWD_FORWARD_IPV4_HEADER_MINIMUM_LENGTH = sizeof(struct rte_ipv4_hdr);
constexpr uint32_t FWD_FORWARD_IPV6_HEADER_LENGTH = sizeof(struct rte_ipv6_hdr);
constexpr uint32_t FWD_FORWARD_TCP_HEADER_MINIMUM_LENGTH = sizeof(struct rte_tcp_hdr);
constexpr uint32_t FWD_FORWARD_UDP_HEADER_LENGTH = sizeof(struct rte_udp_hdr);
constexpr uint32_t FWD_FORWARD_ICMP_HEADER_MINIMUM_LENGTH = 8;
constexpr uint32_t FWD_FORWARD_ICMPV6_HEADER_MINIMUM_LENGTH = 4;
constexpr uint32_t FWD_FORWARD_L4_PORTS_LENGTH = 4;
constexpr uint32_t FWD_FORWARD_TRACKABLE_MASK_MAXIMUM_SIZE = sizeof(uint32_t) * CHAR_BIT;
constexpr uint32_t FWD_FORWARD_UPDATE_POOL_CAPACITY = FWD_FORWARD_BATCH_SIZE * 3;
constexpr uint32_t FWD_FORWARD_UPDATE_POOL_REFILL_THRESHOLD = FWD_FORWARD_BATCH_SIZE * 2;

static_assert(FWD_FORWARD_BATCH_SIZE <= UINT16_MAX);
static_assert(FWD_FORWARD_BATCH_SIZE <= FWD_FORWARD_TRACKABLE_MASK_MAXIMUM_SIZE);
static_assert(FWD_FORWARD_TX_QUEUE_SIZE <= UINT16_MAX);

struct fwd_packet_batch {
	uint64_t timestamp;
	uint32_t size;
	uint32_t forwarded_count;
	uint32_t dropped_flow_count;
	uint32_t trackable_mask;
	struct fwd_update_pool* update_pool;
	struct rte_mbuf* packets[FWD_FORWARD_BATCH_SIZE];
};

struct fwd_tx_queue {
	uint64_t last_send_timestamp;
	uint32_t size;
	uint32_t trackable_mask;
	struct fwd_update_pool* update_pool;
	struct rte_mbuf* packets[FWD_FORWARD_TX_QUEUE_SIZE];
};

struct fwd_send_state {
	uint32_t total_count;
	uint32_t tx_queue_start_size;
	uint32_t removed_count;
	uint16_t sent_count;
};

enum fwd_forward_packet_status : uint8_t {
	FWD_FORWARD_INVALID_PACKET = 0,
	FWD_FORWARD_DROPPED_PACKET = 1,
	FWD_FORWARD_FORWARDED_PACKET = 2,
	FWD_FORWARD_TRACKABLE_PACKET = 3
};

static __rte_always_inline bool __fwd_forward_receive(
	struct fwd_packet_batch* packet_batch, uint16_t port_id, uint16_t queue_id) {
	assert(packet_batch != nullptr);

	packet_batch->timestamp = rte_rdtsc();
	packet_batch->forwarded_count = 0;
	packet_batch->dropped_flow_count = 0;
	packet_batch->trackable_mask = 0;
	uint16_t received_count = rte_eth_rx_burst(port_id, queue_id, packet_batch->packets, FWD_FORWARD_BATCH_SIZE);
	packet_batch->size = received_count;
	if (received_count == 0)
		return false;

	uint32_t prefetch_count = RTE_MIN(FWD_FORWARD_PREFETCH_OFFSET, packet_batch->size);
	for (uint32_t current = 0; current < prefetch_count; ++current)
		rte_prefetch0(rte_pktmbuf_mtod(packet_batch->packets[current], void*));

	fwd_update_pool_refill(packet_batch->update_pool, false);
	fwd_update_pool_prefetch_range(packet_batch->update_pool, 0, FWD_FORWARD_PREFETCH_OFFSET);
	return true;
}

static __rte_always_inline bool __fwd_forward_process_ipv4_packet_header_checksum(
	[[maybe_unused]] struct rte_mbuf* packet, [[maybe_unused]] struct rte_ipv4_hdr* ipv4_header) {
	assert(packet != nullptr);
	assert(ipv4_header != nullptr);

#if defined(FWD_CHECK_IPV4_HEADER_CHECKSUM) && defined(FWD_RECALCULATE_IPV4_HEADER_NONE_CHECKSUM)
	switch (packet->ol_flags & RTE_MBUF_F_RX_IP_CKSUM_MASK) {
		case RTE_MBUF_F_RX_IP_CKSUM_UNKNOWN:
			return rte_ipv4_cksum(ipv4_header) == 0;
		case RTE_MBUF_F_RX_IP_CKSUM_NONE:
			ipv4_header->hdr_checksum = 0;
			ipv4_header->hdr_checksum = rte_ipv4_cksum(ipv4_header);
			return true;
		case RTE_MBUF_F_RX_IP_CKSUM_GOOD:
			return true;
		case RTE_MBUF_F_RX_IP_CKSUM_BAD:
		default:
			return false;
	}
#elif defined(FWD_CHECK_IPV4_HEADER_CHECKSUM)
	switch (packet->ol_flags & RTE_MBUF_F_RX_IP_CKSUM_MASK) {
		case RTE_MBUF_F_RX_IP_CKSUM_UNKNOWN:
			return rte_ipv4_cksum(ipv4_header) == 0;
		case RTE_MBUF_F_RX_IP_CKSUM_NONE:
		case RTE_MBUF_F_RX_IP_CKSUM_GOOD:
			return true;
		case RTE_MBUF_F_RX_IP_CKSUM_BAD:
		default:
			return false;
	}
#elif defined(FWD_RECALCULATE_IPV4_HEADER_NONE_CHECKSUM)
	if ((packet->ol_flags & RTE_MBUF_F_RX_IP_CKSUM_MASK) == RTE_MBUF_F_RX_IP_CKSUM_NONE) {
		ipv4_header->hdr_checksum = 0;
		ipv4_header->hdr_checksum = rte_ipv4_cksum(ipv4_header);
	}

	return true;
#else
	return true;
#endif
}

static __rte_always_inline enum fwd_forward_packet_status __fwd_forward_process_ipv4_packet(
	struct rte_mbuf* packet, uint32_t l2_header_length, struct fwd_packet_batch* packet_batch) {
	assert(packet != nullptr);
	assert(l2_header_length >= FWD_FORWARD_ETHERNET_HEADER_LENGTH);
	assert(packet_batch != nullptr);

	uint32_t data_length = rte_pktmbuf_data_len(packet);
	uint32_t packet_length = rte_pktmbuf_pkt_len(packet);
	if (unlikely(data_length < l2_header_length + FWD_FORWARD_IPV4_HEADER_MINIMUM_LENGTH))
		return FWD_FORWARD_INVALID_PACKET;

	struct rte_ipv4_hdr* ipv4_header = rte_pktmbuf_mtod_offset(packet, struct rte_ipv4_hdr*, l2_header_length);
	assert(ipv4_header != nullptr);

	if (unlikely((ipv4_header->version_ihl >> 4) != 4))
		return FWD_FORWARD_INVALID_PACKET;

	uint32_t ipv4_header_length = rte_ipv4_hdr_len(ipv4_header);
	uint32_t ipv4_packet_length = rte_be_to_cpu_16(ipv4_header->total_length);
	if (unlikely(ipv4_header_length < FWD_FORWARD_IPV4_HEADER_MINIMUM_LENGTH || 
		ipv4_packet_length < ipv4_header_length || 
		data_length < l2_header_length + ipv4_header_length || 
		packet_length < l2_header_length + ipv4_packet_length))
		return FWD_FORWARD_INVALID_PACKET;

	if (unlikely(!__fwd_forward_process_ipv4_packet_header_checksum(packet, ipv4_header)))
		return FWD_FORWARD_INVALID_PACKET;

	if (unlikely(ipv4_header_length != FWD_FORWARD_IPV4_HEADER_MINIMUM_LENGTH || 
		(ipv4_header->fragment_offset & rte_cpu_to_be_16(RTE_IPV4_HDR_MF_FLAG | RTE_IPV4_HDR_OFFSET_MASK))))
		return FWD_FORWARD_FORWARDED_PACKET;

	uint32_t l4_header_minimum_length;
	switch (ipv4_header->next_proto_id) {
		case IPPROTO_TCP:
			l4_header_minimum_length = FWD_FORWARD_TCP_HEADER_MINIMUM_LENGTH;
			break;
		case IPPROTO_UDP:
			l4_header_minimum_length = FWD_FORWARD_UDP_HEADER_LENGTH;
			break;
		case IPPROTO_ICMP:
			l4_header_minimum_length = FWD_FORWARD_ICMP_HEADER_MINIMUM_LENGTH;
			break;
		default:
			return FWD_FORWARD_FORWARDED_PACKET;
	}

	if (unlikely(ipv4_packet_length - FWD_FORWARD_IPV4_HEADER_MINIMUM_LENGTH < l4_header_minimum_length || 
		data_length < l2_header_length + FWD_5TUPLE_IPV4_LOAD_END))
		return FWD_FORWARD_FORWARDED_PACKET;

	struct fwd_update* update = nullptr;
	if (unlikely(!fwd_update_pool_acquire(packet_batch->update_pool, &update))) {
		++packet_batch->dropped_flow_count;
		return FWD_FORWARD_FORWARDED_PACKET;
	}

	assert(update != nullptr);

	update->timestamp = packet_batch->timestamp;
	update->size = packet_length;
	update->ip_version = FWD_IPV4;
	update->type = FWD_UPDATE_RX_TX;
	fwd_get_ipv4_5tuple(ipv4_header, &update->ipv4_5tuple);
	packet_batch->trackable_mask |= RTE_BIT32(packet_batch->forwarded_count);
	
	return FWD_FORWARD_TRACKABLE_PACKET;
}

static __rte_always_inline enum fwd_forward_packet_status __fwd_forward_process_ipv6_packet(
	const struct rte_mbuf* packet, uint32_t l2_header_length, struct fwd_packet_batch* packet_batch) {
	assert(packet != nullptr);
	assert(l2_header_length >= FWD_FORWARD_ETHERNET_HEADER_LENGTH);
	assert(packet_batch != nullptr);

	uint32_t data_length = rte_pktmbuf_data_len(packet);
	uint32_t packet_length = rte_pktmbuf_pkt_len(packet);
	if (unlikely(data_length < l2_header_length + FWD_FORWARD_IPV6_HEADER_LENGTH))
		return FWD_FORWARD_INVALID_PACKET;

	const struct rte_ipv6_hdr* ipv6_header = rte_pktmbuf_mtod_offset(
		packet, const struct rte_ipv6_hdr*, l2_header_length);
	assert(ipv6_header != nullptr);

	if (unlikely((rte_be_to_cpu_32(ipv6_header->vtc_flow) >> 28) != 6))
		return FWD_FORWARD_INVALID_PACKET;

	uint32_t ipv6_payload_length = rte_be_to_cpu_16(ipv6_header->payload_len);
	if (unlikely(packet_length < l2_header_length + FWD_FORWARD_IPV6_HEADER_LENGTH + ipv6_payload_length))
		return FWD_FORWARD_INVALID_PACKET;

	uint32_t l4_header_minimum_length;
	switch (ipv6_header->proto) {
		case IPPROTO_TCP:
			l4_header_minimum_length = FWD_FORWARD_TCP_HEADER_MINIMUM_LENGTH;
			break;
		case IPPROTO_UDP:
			l4_header_minimum_length = FWD_FORWARD_UDP_HEADER_LENGTH;
			break;
		case IPPROTO_ICMPV6:
			l4_header_minimum_length = FWD_FORWARD_ICMPV6_HEADER_MINIMUM_LENGTH;
			break;
		default:
			return FWD_FORWARD_FORWARDED_PACKET;
	}

	if (unlikely(ipv6_payload_length < l4_header_minimum_length || 
		data_length < l2_header_length + FWD_FORWARD_IPV6_HEADER_LENGTH + FWD_FORWARD_L4_PORTS_LENGTH || 
		data_length + rte_pktmbuf_tailroom(packet) < l2_header_length + FWD_5TUPLE_IPV6_LOAD_END))
		return FWD_FORWARD_FORWARDED_PACKET;

	struct fwd_update* update = nullptr;
	if (unlikely(!fwd_update_pool_acquire(packet_batch->update_pool, &update))) {
		++packet_batch->dropped_flow_count;
		return FWD_FORWARD_FORWARDED_PACKET;
	}

	assert(update != nullptr);

	update->timestamp = packet_batch->timestamp;
	update->size = packet_length;
	update->ip_version = FWD_IPV6;
	update->type = FWD_UPDATE_RX_TX;
	fwd_get_ipv6_5tuple(ipv6_header, &update->ipv6_5tuple);
	packet_batch->trackable_mask |= RTE_BIT32(packet_batch->forwarded_count);

	return FWD_FORWARD_TRACKABLE_PACKET;
}

static __rte_always_inline enum fwd_forward_packet_status __fwd_forward_process_packet(
	struct fwd_packet_batch* packet_batch, uint32_t position, const struct fwd_global_config* global_config) {
	assert(packet_batch != nullptr);
	assert(position < packet_batch->size);
	assert(global_config != nullptr);

	struct rte_mbuf* packet = packet_batch->packets[position];
	assert(packet != nullptr);

	uint32_t data_length = rte_pktmbuf_data_len(packet);
	if (unlikely(data_length < FWD_FORWARD_ETHERNET_HEADER_LENGTH))
		return FWD_FORWARD_INVALID_PACKET;

	struct rte_ether_hdr* ethernet_header = rte_pktmbuf_mtod(packet, struct rte_ether_hdr*);
	assert(ethernet_header != nullptr);

	uint32_t l2_header_length = FWD_FORWARD_ETHERNET_HEADER_LENGTH;
	rte_be16_t ethernet_type = ethernet_header->ether_type;
	if (ethernet_type == rte_cpu_to_be_16(RTE_ETHER_TYPE_QINQ)) {
		if (unlikely(data_length < l2_header_length + FWD_FORWARD_VLAN_HEADER_LENGTH))
			return FWD_FORWARD_INVALID_PACKET;

		ethernet_type = rte_pktmbuf_mtod_offset(packet, const struct rte_vlan_hdr*, l2_header_length)->eth_proto;
		l2_header_length += FWD_FORWARD_VLAN_HEADER_LENGTH;
	}

	if (ethernet_type == rte_cpu_to_be_16(RTE_ETHER_TYPE_VLAN)) {
		if (unlikely(data_length < l2_header_length + FWD_FORWARD_VLAN_HEADER_LENGTH))
			return FWD_FORWARD_INVALID_PACKET;

		ethernet_type = rte_pktmbuf_mtod_offset(packet, const struct rte_vlan_hdr*, l2_header_length)->eth_proto;
		l2_header_length += FWD_FORWARD_VLAN_HEADER_LENGTH;
	}

	enum fwd_forward_packet_status packet_status = FWD_FORWARD_INVALID_PACKET;
	if (likely(ethernet_type == rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4)))
		packet_status = __fwd_forward_process_ipv4_packet(packet, l2_header_length, packet_batch);
	else if (likely(ethernet_type == rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV6)))
		packet_status = __fwd_forward_process_ipv6_packet(packet, l2_header_length, packet_batch);
	else
		return FWD_FORWARD_DROPPED_PACKET;

	if (unlikely(packet_status < FWD_FORWARD_FORWARDED_PACKET))
		return packet_status;

	rte_ether_addr_copy(global_config->src_mac, &ethernet_header->src_addr);
	rte_ether_addr_copy(global_config->dst_mac, &ethernet_header->dst_addr);
	return packet_status;
}

static __rte_always_inline void __fwd_forward_process(
	struct fwd_packet_batch* packet_batch, struct fwd_forward_lcore_config* lcore_config) {
	assert(packet_batch != nullptr);
	assert(lcore_config != nullptr);

	if (packet_batch->size == 0)
		return;

	const struct fwd_global_config* global_config = lcore_config->global_config;
	assert(global_config != nullptr);

	uint64_t invalid_packet_count = 0;
	uint64_t dropped_packet_count = 0;
	for (uint32_t current = 0; current < packet_batch->size; ++current) {
		uint32_t prefetch_position = current + FWD_FORWARD_PREFETCH_OFFSET;
		if (prefetch_position < packet_batch->size)
			rte_prefetch0(rte_pktmbuf_mtod(packet_batch->packets[prefetch_position], void*));

		enum fwd_forward_packet_status packet_status = __fwd_forward_process_packet(
			packet_batch, current, global_config);
		if (unlikely(packet_status < FWD_FORWARD_FORWARDED_PACKET)) {
			rte_pktmbuf_free(packet_batch->packets[current]);
			if (packet_status == FWD_FORWARD_INVALID_PACKET)
				++invalid_packet_count;
			else if (packet_status == FWD_FORWARD_DROPPED_PACKET)
				++dropped_packet_count;
		}
		else {
			if (likely(packet_status == FWD_FORWARD_TRACKABLE_PACKET))
				fwd_update_pool_prefetch(packet_batch->update_pool, FWD_FORWARD_PREFETCH_OFFSET);

			if (unlikely(packet_batch->forwarded_count < current))
				packet_batch->packets[packet_batch->forwarded_count] = packet_batch->packets[current];

			++packet_batch->forwarded_count;
		}
	}

	packet_batch->size = packet_batch->forwarded_count;
	fwd_common_add_counter(&lcore_config->invalid_packet_count, invalid_packet_count);
	fwd_common_add_counter(&lcore_config->dropped_packet_count, dropped_packet_count);
	fwd_common_add_counter(&lcore_config->dropped_rx_flow_count, packet_batch->dropped_flow_count);
	uint32_t trackable_packet_count = rte_popcount32(packet_batch->trackable_mask) + packet_batch->dropped_flow_count;
	if (unlikely(packet_batch->forwarded_count != trackable_packet_count)) {
		assert(packet_batch->forwarded_count > trackable_packet_count);

		fwd_common_add_counter(
			&lcore_config->not_tracked_packet_count, packet_batch->forwarded_count - trackable_packet_count);
	}
}

static __rte_always_inline uint32_t __fwd_forward_select_set_bit(uint32_t trackable_mask, uint32_t index) {
	assert(index < rte_popcount32(trackable_mask));

#ifdef __BMI2__
	return rte_ctz32(_pdep_u32(UINT32_C(1) << index, trackable_mask));
#else
	for (uint32_t current = 0; current < index; ++current)
		trackable_mask &= trackable_mask - 1;

	return rte_ctz32(trackable_mask);
#endif
}

static __rte_always_inline void __fwd_forward_transmit(
	struct fwd_packet_batch* packet_batch, 
	struct fwd_tx_queue* tx_queue, 
	uint16_t port_id, 
	uint16_t queue_id, 
	struct fwd_send_state* send_state) {
	assert(packet_batch != nullptr);
	assert(packet_batch->size > 0);
	assert(tx_queue != nullptr);
	assert(send_state != nullptr);
	assert(send_state->total_count > 0);

	packet_batch->forwarded_count = 0;
	uint16_t sendable_count = (uint16_t)send_state->total_count;
	if (tx_queue->size == 0 && send_state->total_count >= FWD_FORWARD_DIRECT_SEND_THRESHOLD) {
		send_state->sent_count = rte_eth_tx_burst(port_id, queue_id, packet_batch->packets, sendable_count);
		packet_batch->forwarded_count = send_state->sent_count;
		if (unlikely(send_state->total_count > send_state->sent_count)) {
			uint32_t unsent_count = send_state->total_count - send_state->sent_count;
			size_t moved_memory_size = unsent_count * sizeof(struct rte_mbuf*);
			rte_memcpy(tx_queue->packets, &packet_batch->packets[send_state->sent_count], moved_memory_size);
			tx_queue->size = unsent_count;
		}
	}
	else {
		size_t packet_batch_memory_size = packet_batch->size * sizeof(struct rte_mbuf*);
		rte_memcpy(&tx_queue->packets[tx_queue->size], packet_batch->packets, packet_batch_memory_size);
		if (send_state->total_count >= FWD_FORWARD_SEND_THRESHOLD) {
			tx_queue->size = 0;
			send_state->sent_count = rte_eth_tx_burst(port_id, queue_id, tx_queue->packets, sendable_count);
			if (likely(send_state->sent_count > send_state->tx_queue_start_size))
				packet_batch->forwarded_count = send_state->sent_count - send_state->tx_queue_start_size;

			if (unlikely(send_state->total_count > send_state->sent_count)) {
				assert(packet_batch->forwarded_count < FWD_FORWARD_BATCH_SIZE);

				uint32_t unsent_count = send_state->total_count - send_state->sent_count;
				uint32_t moved_count = RTE_MIN(FWD_FORWARD_BATCH_SIZE, unsent_count);
				size_t moved_memory_size = moved_count * sizeof(struct rte_mbuf*);
				memmove(tx_queue->packets, &tx_queue->packets[send_state->sent_count], moved_memory_size);
				tx_queue->size = moved_count;
				uint32_t accepted_count = send_state->sent_count + moved_count;
				send_state->removed_count = send_state->total_count - accepted_count;
				if (unlikely(send_state->removed_count > 0)) {
					assert(packet_batch->size >= send_state->removed_count);

					packet_batch->size -= send_state->removed_count;
					for (uint32_t current = accepted_count; current < send_state->total_count; ++current)
						rte_pktmbuf_free(tx_queue->packets[current]);

					if (unlikely(packet_batch->size == 0))
						packet_batch->trackable_mask = 0;
					else
						packet_batch->trackable_mask &= RTE_BIT32(packet_batch->size) - 1;
				}
			}
		}
		else {
			tx_queue->size = send_state->total_count;
		}
	}

	assert(tx_queue->size <= FWD_FORWARD_BATCH_SIZE);
}

static __rte_always_inline void __fwd_forward_complete_sent(
	struct fwd_packet_batch* packet_batch, 
	struct fwd_tx_queue* tx_queue, 
	const struct fwd_send_state* send_state, 
	uint64_t timestamp) {
	assert(packet_batch != nullptr);
	assert(tx_queue != nullptr);
	assert(send_state != nullptr);
	assert(send_state->sent_count > 0);

	tx_queue->last_send_timestamp = timestamp;
	if (likely(tx_queue->trackable_mask != 0)) {
		uint32_t tx_queue_sent_count = RTE_MIN(send_state->tx_queue_start_size, send_state->sent_count);
		uint32_t trackable_count;
		if (likely(tx_queue_sent_count == send_state->tx_queue_start_size))
			trackable_count = rte_popcount32(tx_queue->trackable_mask);
		else {
			assert(tx_queue_sent_count < FWD_FORWARD_BATCH_SIZE);
			trackable_count = rte_popcount32(tx_queue->trackable_mask & (RTE_BIT32(tx_queue_sent_count) - 1));
		}

		for (uint32_t current = 0; current < trackable_count; ++current) {
			struct fwd_update* update = nullptr;
			[[maybe_unused]] bool received = fwd_update_pool_get(tx_queue->update_pool, current, &update);
			assert(received);
			assert(update != nullptr);

			update->timestamp = packet_batch->timestamp;
		}

		[[maybe_unused]] uint32_t flushed_count = fwd_update_pool_flush_range(tx_queue->update_pool, trackable_count);
		assert(trackable_count == flushed_count);

		fwd_update_pool_refill(tx_queue->update_pool, false);
	}
}

static __rte_always_inline void __fwd_forward_keep_unsent(
	struct fwd_packet_batch* packet_batch, struct fwd_tx_queue* tx_queue, const struct fwd_send_state* send_state) {
	assert(packet_batch != nullptr);
	assert(tx_queue != nullptr);
	assert(tx_queue->size > 0);
	assert(send_state != nullptr);
	assert(packet_batch->forwarded_count < FWD_FORWARD_BATCH_SIZE);

	uint32_t sent_trackable_count = rte_popcount32(
		packet_batch->trackable_mask & (RTE_BIT32(packet_batch->forwarded_count) - 1));
	uint32_t total_trackable_count = fwd_update_pool_get_filled(packet_batch->update_pool);
	for (uint32_t current = sent_trackable_count; current < total_trackable_count; ++current) {
		struct fwd_update* update = nullptr;
		[[maybe_unused]] bool received = fwd_update_pool_get(packet_batch->update_pool, current, &update);
		assert(received);
		assert(update != nullptr);

		update->type = FWD_UPDATE_RX;
	}

	uint32_t trackable_mask_size = 0;
	if (send_state->sent_count >= send_state->tx_queue_start_size)
		tx_queue->trackable_mask = 0;
	else {
		trackable_mask_size = send_state->tx_queue_start_size - send_state->sent_count;
		tx_queue->trackable_mask >>= send_state->sent_count;
	}

	if (likely(tx_queue->size > trackable_mask_size && packet_batch->trackable_mask != 0)) {
		assert(trackable_mask_size < FWD_FORWARD_BATCH_SIZE);

		packet_batch->trackable_mask >>= packet_batch->forwarded_count;
		if (likely(packet_batch->trackable_mask != 0)) {
			uint32_t unsent_trackable_count = rte_popcount32(packet_batch->trackable_mask);
			uint32_t trackable_count = sent_trackable_count + unsent_trackable_count;
			uint32_t copied_count = 0;
			for (uint32_t current = sent_trackable_count; current < trackable_count; ++current) {
				struct fwd_update* src_update = nullptr;
				[[maybe_unused]] bool received = fwd_update_pool_get(packet_batch->update_pool, current, &src_update);
				assert(received);
				assert(src_update != nullptr);

				struct fwd_update* dst_update = nullptr;
				if (unlikely(!fwd_update_pool_acquire(tx_queue->update_pool, &dst_update)))
					break;

				assert(dst_update != nullptr);

				*dst_update = *src_update;
				dst_update->type = FWD_UPDATE_TX;
				++copied_count;
			}

			if (likely(copied_count > 0)) {
				if (unlikely(copied_count < unsent_trackable_count)) {
					uint32_t copied_position = __fwd_forward_select_set_bit(
						packet_batch->trackable_mask, copied_count - 1);
					packet_batch->trackable_mask &= RTE_BIT32(copied_position + 1) - 1;
				}

				tx_queue->trackable_mask |= RTE_SHIFT_VAL32(packet_batch->trackable_mask, trackable_mask_size);
			}
			
			packet_batch->dropped_flow_count += unsent_trackable_count - copied_count;
		}
	}
}

static __rte_always_inline void __fwd_forward_send(
	struct fwd_packet_batch* packet_batch, 
	struct fwd_tx_queue* tx_queue, 
	struct fwd_forward_lcore_config* lcore_config, 
	uint64_t timestamp) {
	assert(packet_batch != nullptr);
	assert(packet_batch->size <= FWD_FORWARD_BATCH_SIZE);
	assert(tx_queue != nullptr);
	assert(tx_queue->size <= FWD_FORWARD_BATCH_SIZE);
	assert(lcore_config != nullptr);

	if (packet_batch->size == 0)
		return;

	const struct fwd_global_config* global_config = lcore_config->global_config;
	assert(global_config != nullptr);

	struct fwd_send_state send_state;
	send_state.tx_queue_start_size = tx_queue->size;
	send_state.total_count = tx_queue->size + packet_batch->size;
	assert(send_state.total_count <= FWD_FORWARD_TX_QUEUE_SIZE);

	if (tx_queue->size > 0 && send_state.total_count >= FWD_FORWARD_SEND_THRESHOLD)
		fwd_update_pool_prefetch_filled(tx_queue->update_pool);

	send_state.sent_count = 0;
	send_state.removed_count = 0;
	__fwd_forward_transmit(packet_batch, tx_queue, global_config->dst_port_id, lcore_config->dst_queue_id, &send_state);
	if (unlikely(tx_queue->size > 0)) {
		assert(packet_batch->forwarded_count < FWD_FORWARD_BATCH_SIZE);

		uint32_t unsent_trackable_count = rte_popcount32(packet_batch->trackable_mask >> packet_batch->forwarded_count);
		fwd_update_pool_prefetch_range(tx_queue->update_pool, 0, unsent_trackable_count);
	}

	if (send_state.sent_count > 0)
		__fwd_forward_complete_sent(packet_batch, tx_queue, &send_state, timestamp);

	if (likely(tx_queue->size == 0))
		tx_queue->trackable_mask = 0;
	else
		__fwd_forward_keep_unsent(packet_batch, tx_queue, &send_state);

	[[maybe_unused]] uint32_t filled_count = fwd_update_pool_get_filled(packet_batch->update_pool);
	[[maybe_unused]] uint32_t flushed_count = fwd_update_pool_flush(packet_batch->update_pool);
	assert(filled_count == flushed_count);

	fwd_common_add_counter(&lcore_config->dropped_tx_flow_count, packet_batch->dropped_flow_count);
	fwd_common_add_counter(&lcore_config->lost_packet_count, send_state.removed_count);
}

static __rte_always_inline void __fwd_forward_force_send(
	struct fwd_tx_queue* tx_queue, uint64_t timestamp, struct fwd_forward_lcore_config* lcore_config) {
	assert(tx_queue != nullptr);
	assert(tx_queue->size <= FWD_FORWARD_BATCH_SIZE);
	assert(lcore_config != nullptr);

	tx_queue->last_send_timestamp = timestamp;
	if (tx_queue->size == 0)
		return;

	const struct fwd_global_config* global_config = lcore_config->global_config;
	assert(global_config != nullptr);

	fwd_update_pool_prefetch_filled(tx_queue->update_pool);
	uint16_t sent_count = rte_eth_tx_burst(
		global_config->dst_port_id, lcore_config->dst_queue_id, tx_queue->packets, tx_queue->size);
	if (unlikely(tx_queue->size > sent_count)) {
		assert(sent_count < FWD_FORWARD_BATCH_SIZE);

		tx_queue->trackable_mask &= RTE_BIT32(sent_count) - 1;
		for (uint32_t current = sent_count; current < tx_queue->size; ++current)
			rte_pktmbuf_free(tx_queue->packets[current]);

		fwd_common_add_counter(&lcore_config->lost_packet_count, tx_queue->size - sent_count);
	}
	
	uint32_t sent_trackable_count = rte_popcount32(tx_queue->trackable_mask);
	for (uint32_t current = 0; current < sent_trackable_count; ++current) {
		struct fwd_update* update = nullptr;
		[[maybe_unused]] bool received = fwd_update_pool_get(tx_queue->update_pool, current, &update);
		assert(received);
		assert(update != nullptr);

		update->timestamp = tx_queue->last_send_timestamp;
	}

	[[maybe_unused]] uint32_t flushed_count = fwd_update_pool_flush_range(tx_queue->update_pool, sent_trackable_count);
	assert(sent_trackable_count == flushed_count);

	fwd_update_pool_clear(tx_queue->update_pool);
	fwd_update_pool_refill(tx_queue->update_pool, false);
	tx_queue->size = 0;
	tx_queue->trackable_mask = 0;
}

int fwd_forward(void* lcore_config_argument) {
	assert(lcore_config_argument != nullptr);

	struct fwd_forward_lcore_config* lcore_config = lcore_config_argument;
	const struct fwd_global_config* global_config = lcore_config->global_config;
	assert(global_config != nullptr);

	FWD_LOG_DEBUG("Forward lcore with ID %u has been started\n", lcore_config->lcore_id);

	const uint64_t tsc_hz = global_config->tsc_hz;
	const uint64_t force_send_interval = (tsc_hz + US_PER_S - 1) / US_PER_S * FWD_FORWARD_FORCE_SEND_INTERVAL_US;
	struct fwd_update* update_pool_memory[FWD_FORWARD_UPDATE_POOL_CAPACITY * 2];
	struct fwd_update_pool update_pools[2];
	for (uint32_t current = 0; current < 2; ++current) {
		[[maybe_unused]] bool update_pool_init_result = fwd_update_pool_init(
			&update_pools[current], 
			lcore_config->update_bus, 
			&update_pool_memory[FWD_FORWARD_UPDATE_POOL_CAPACITY * current], 
			FWD_FORWARD_UPDATE_POOL_CAPACITY, 
			FWD_FORWARD_UPDATE_POOL_REFILL_THRESHOLD);
		
		assert(update_pool_init_result);
	}

	struct fwd_packet_batch packet_batches[2];
	for (uint32_t current = 0; current < 2; ++current) {
		struct fwd_packet_batch* packet_batch = &packet_batches[current];
		packet_batch->timestamp = 0;
		packet_batch->size = 0;
		packet_batch->forwarded_count = 0;
		packet_batch->dropped_flow_count = 0;
		packet_batch->trackable_mask = 0;
		packet_batch->update_pool = &update_pools[0];
	}

	struct fwd_tx_queue tx_queue;
	tx_queue.last_send_timestamp = 0;
	tx_queue.size = 0;
	tx_queue.trackable_mask = 0;
	tx_queue.update_pool = &update_pools[1];
	fwd_update_pool_refill(tx_queue.update_pool, false);

	uint64_t current_timestamp = rte_rdtsc();
	__fwd_forward_receive(&packet_batches[0], global_config->src_port_id, lcore_config->src_queue_id);
	uint32_t executable_packet_batch_number = 0;
	uint32_t fillable_packet_batch_number = 1;
	while (!atomic_load_explicit(&fwd_force_quit, memory_order_acquire)) {
		if (unlikely(current_timestamp - tx_queue.last_send_timestamp > force_send_interval))
			__fwd_forward_force_send(&tx_queue, current_timestamp, lcore_config);

		current_timestamp = rte_rdtsc();
		struct fwd_packet_batch* executable_packet_batch = &packet_batches[executable_packet_batch_number];
		__fwd_forward_process(executable_packet_batch, lcore_config);
		struct fwd_packet_batch* fillable_packet_batch = &packet_batches[fillable_packet_batch_number];
		__fwd_forward_receive(fillable_packet_batch, global_config->src_port_id, lcore_config->src_queue_id);
		__fwd_forward_send(executable_packet_batch, &tx_queue, lcore_config, current_timestamp);
		executable_packet_batch_number = (executable_packet_batch_number + 1) % 2;
		fillable_packet_batch_number = (fillable_packet_batch_number + 1) % 2;
	}

	current_timestamp = rte_rdtsc();
	struct fwd_packet_batch* filled_packet_batch = &packet_batches[executable_packet_batch_number];
	__fwd_forward_process(filled_packet_batch, lcore_config);
	__fwd_forward_send(filled_packet_batch, &tx_queue, lcore_config, current_timestamp);
	__fwd_forward_force_send(&tx_queue, current_timestamp, lcore_config);
	atomic_store_explicit(&lcore_config->forward_completed, true, memory_order_release);

	FWD_LOG_DEBUG("Forward lcore with ID %u has been completed\n", lcore_config->lcore_id);

	return EXIT_SUCCESS;
}