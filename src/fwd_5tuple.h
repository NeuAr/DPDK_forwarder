#ifndef FWD_5TUPLE_H
#define FWD_5TUPLE_H

#include <assert.h>
#include <emmintrin.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>

#include <rte_branch_prediction.h>
#include <rte_byteorder.h>
#include <rte_common.h>
#include <rte_ip.h>
#include <rte_vect.h>

union fwd_ipv4_5tuple {
	struct {
		uint8_t padding_begin;
		uint8_t proto;
		uint16_t padding;
		uint32_t src_ip;
		uint32_t dst_ip;
		uint16_t src_port;
		uint16_t dst_port;
	};
	xmm_t xmm;
};

static_assert(sizeof(union fwd_ipv4_5tuple) == 16);

constexpr uint32_t FWD_IPV6_ADDR_LENGTH = 16;
constexpr uint32_t FWD_IPV6_5TUPLE_XMM_COUNT = 3;
constexpr uint32_t FWD_BITS_0_31 = 0xffffffff;
constexpr uint32_t FWD_BITS_8_15 = 0x0000ff00;
constexpr uint32_t FWD_BITS_16_23 = 0x00ff0000;

union fwd_ipv6_5tuple {
	struct {
		uint16_t padding_begin;
		uint8_t proto;
		uint8_t padding;
		uint8_t src_ip[FWD_IPV6_ADDR_LENGTH];
		uint8_t dst_ip[FWD_IPV6_ADDR_LENGTH];
		uint16_t src_port;
		uint16_t dst_port;
		uint64_t padding_end;
	};
	xmm_t xmm[FWD_IPV6_5TUPLE_XMM_COUNT];
};

static_assert(sizeof(union fwd_ipv6_5tuple) == 48);

constexpr uint32_t FWD_5TUPLE_IPV4_OFFSET = offsetof(struct rte_ipv4_hdr, time_to_live);
constexpr uint32_t FWD_5TUPLE_IPV4_LENGTH = sizeof(union fwd_ipv4_5tuple);
constexpr uint32_t FWD_5TUPLE_IPV6_OFFSET = offsetof(struct rte_ipv6_hdr, payload_len);
constexpr uint32_t FWD_5TUPLE_IPV6_LENGTH = sizeof(union fwd_ipv6_5tuple);
constexpr uint32_t FWD_5TUPLE_IPV4_LOAD_END = FWD_5TUPLE_IPV4_OFFSET + FWD_5TUPLE_IPV4_LENGTH;
constexpr uint32_t FWD_5TUPLE_IPV6_LOAD_END = FWD_5TUPLE_IPV6_OFFSET + FWD_5TUPLE_IPV6_LENGTH;

static __rte_always_inline void fwd_get_ipv4_5tuple(
	const struct rte_ipv4_hdr* ipv4_header, union fwd_ipv4_5tuple* ipv4_5tuple) {
	assert(ipv4_header != nullptr);
	assert(ipv4_5tuple != nullptr);
	assert(ipv4_header->version_ihl == RTE_IPV4_VHL_DEF);
	assert(!(ipv4_header->fragment_offset & rte_cpu_to_be_16(RTE_IPV4_HDR_MF_FLAG | RTE_IPV4_HDR_OFFSET_MASK)));
	assert(
		ipv4_header->next_proto_id == IPPROTO_TCP || 
		ipv4_header->next_proto_id == IPPROTO_UDP || 
		ipv4_header->next_proto_id == IPPROTO_ICMP);
	
	static const rte_xmm_t mask = { .u32 = { FWD_BITS_8_15, FWD_BITS_0_31, FWD_BITS_0_31, FWD_BITS_0_31 } };

	const void* data = (const uint8_t*)ipv4_header + FWD_5TUPLE_IPV4_OFFSET;
	// Dst port, src port, dst IP address, src IP address, protocol
	__m128i simd_data = _mm_loadu_si128((const __m128i*)data);
	ipv4_5tuple->xmm = _mm_and_si128(simd_data, mask.x);
	if (unlikely(ipv4_5tuple->proto != IPPROTO_TCP && ipv4_5tuple->proto != IPPROTO_UDP)) {
		ipv4_5tuple->src_port = 0;
		ipv4_5tuple->dst_port = 0;
	}
}

static __rte_always_inline void fwd_get_ipv6_5tuple(
	const struct rte_ipv6_hdr* ipv6_header, union fwd_ipv6_5tuple* ipv6_5tuple) {
	assert(ipv6_header != nullptr);
	assert(ipv6_5tuple != nullptr);
	assert(
		ipv6_header->proto == IPPROTO_TCP || 
		ipv6_header->proto == IPPROTO_UDP || 
		ipv6_header->proto == IPPROTO_ICMPV6);

	static const rte_xmm_t mask_first = { .u32 = { FWD_BITS_16_23, FWD_BITS_0_31, FWD_BITS_0_31, FWD_BITS_0_31 } };
	static const rte_xmm_t mask_second = { .u32 = { FWD_BITS_0_31, FWD_BITS_0_31, 0, 0 } };

	const void* data = (const uint8_t*)ipv6_header + FWD_5TUPLE_IPV6_OFFSET;
	const void* data_first = ((const uint8_t*)data) + sizeof(xmm_t);
	const void* data_second = ((const uint8_t*)data) + sizeof(xmm_t) + sizeof(xmm_t);
	// Src IP address lower 96 bits, protocol
	__m128i simd_data = _mm_loadu_si128((const __m128i*)data);
	ipv6_5tuple->xmm[0] = _mm_and_si128(simd_data, mask_first.x);
	// Dst IP address lower 96 bits, src IP address higher 32 bits
	ipv6_5tuple->xmm[1] = _mm_loadu_si128(data_first);
	// Dst port, src port, dst IP address higher 32 bits
	simd_data = _mm_loadu_si128((const __m128i*)data_second);
	ipv6_5tuple->xmm[2] = _mm_and_si128(simd_data, mask_second.x);
	if (unlikely(ipv6_5tuple->proto != IPPROTO_TCP && ipv6_5tuple->proto != IPPROTO_UDP)) {
		ipv6_5tuple->src_port = 0;
		ipv6_5tuple->dst_port = 0;
	}
}

#endif /* FWD_5TUPLE_H */