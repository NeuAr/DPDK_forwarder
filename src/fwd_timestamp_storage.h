#ifndef FWD_TIMESTAMP_STORAGE_H
#define FWD_TIMESTAMP_STORAGE_H

#include <assert.h>
#include <immintrin.h>
#include <stdint.h>

#include <rte_bitops.h>
#include <rte_branch_prediction.h>
#include <rte_common.h>

constexpr uint32_t FWD_TIMESTAMP_STORAGE_BLOCK_SHIFT = 12;
constexpr uint32_t FWD_TIMESTAMP_STORAGE_BLOCK_SIZE = 1 << FWD_TIMESTAMP_STORAGE_BLOCK_SHIFT;
constexpr uint64_t FWD_EMPTY_TIMESTAMP = (uint64_t)INT64_MAX;

struct fwd_timestamp_storage {
	uint64_t* timestamps;
	uint64_t* block_minimum_timestamps;
	uint32_t* block_minimum_positions;
	uint64_t timestamp_base;
	uint32_t capacity;
	uint32_t block_count;
};

__rte_cold struct fwd_timestamp_storage* fwd_timestamp_storage_create(
	uint32_t capacity, uint64_t timestamp_base, int32_t socket_id);
__rte_cold void fwd_timestamp_storage_free(struct fwd_timestamp_storage* timestamp_storage);
__rte_noinline void __fwd_timestamp_storage_recalculate_block_minimum(
	struct fwd_timestamp_storage* timestamp_storage, uint32_t block_number);

static __rte_always_inline __m256i __fwd_timestamp_storage_get_minimum(__m256i left, __m256i right) {
	return _mm256_blendv_epi8(left, right, _mm256_cmpgt_epi64(left, right));
}

static __rte_always_inline uint32_t __fwd_timestamp_storage_get_block_minimum_position(
	const uint64_t* block, uint32_t block_size) {
	assert(block != nullptr);
	assert(block_size > 0);

	uint64_t minimum_timestamp = block[0];
	uint32_t block_position = 0;
	if (block_size > 16) {
		__m256i accumulator_0 = _mm256_loadu_si256((const __m256i*)(block + 0));
		__m256i accumulator_1 = _mm256_loadu_si256((const __m256i*)(block + 4));
		__m256i accumulator_2 = _mm256_loadu_si256((const __m256i*)(block + 8));
		__m256i accumulator_3 = _mm256_loadu_si256((const __m256i*)(block + 12));
		for (block_position = 16; block_position + 16 <= block_size; block_position += 16) {
			accumulator_0 = __fwd_timestamp_storage_get_minimum(
				accumulator_0, _mm256_loadu_si256((const __m256i*)(block + block_position)));
			accumulator_1 = __fwd_timestamp_storage_get_minimum(
				accumulator_1, _mm256_loadu_si256((const __m256i*)(block + block_position + 4)));
			accumulator_2 = __fwd_timestamp_storage_get_minimum(
				accumulator_2, _mm256_loadu_si256((const __m256i*)(block + block_position + 8)));
			accumulator_3 = __fwd_timestamp_storage_get_minimum(
				accumulator_3, _mm256_loadu_si256((const __m256i*)(block + block_position + 12)));
		}

		accumulator_0 = __fwd_timestamp_storage_get_minimum(
			__fwd_timestamp_storage_get_minimum(accumulator_0, accumulator_1), 
			__fwd_timestamp_storage_get_minimum(accumulator_2, accumulator_3));

		uint64_t minimum_timestamps[4];
		_mm256_storeu_si256((__m256i*)minimum_timestamps, accumulator_0);
		minimum_timestamp = minimum_timestamps[0];
		for (int current = 1; current < 4; ++current)
			minimum_timestamp = RTE_MIN(minimum_timestamp, minimum_timestamps[current]);
	}

	for (; block_position < block_size; ++block_position)
		minimum_timestamp = RTE_MIN(minimum_timestamp, block[block_position]);

	const __m256i vector_minimum_timestamp = _mm256_set1_epi64x((long long)minimum_timestamp);
	for (block_position = 0; block_position + 4 <= block_size; block_position += 4) {
		__m256i compare_result = _mm256_cmpeq_epi64(
			_mm256_loadu_si256((const __m256i*)(block + block_position)), vector_minimum_timestamp);
		int position_mask = _mm256_movemask_pd(_mm256_castsi256_pd(compare_result));
		if (position_mask)
			return block_position + rte_bsf32((uint32_t)position_mask);
	}

	for (; block_position < block_size; ++block_position) {
		if (block[block_position] == minimum_timestamp)
			return block_position;
	}

	return 0;
}

static __rte_always_inline void __fwd_timestamp_storage_set(
	struct fwd_timestamp_storage* timestamp_storage, uint32_t position, uint64_t timestamp) {
	assert(timestamp_storage != nullptr);
	assert(position < timestamp_storage->capacity);
	assert(timestamp <= FWD_EMPTY_TIMESTAMP);

	uint32_t block_number = position >> FWD_TIMESTAMP_STORAGE_BLOCK_SHIFT;
	timestamp_storage->timestamps[position] = timestamp;
	if (timestamp < timestamp_storage->block_minimum_timestamps[block_number]) {
		timestamp_storage->block_minimum_timestamps[block_number] = timestamp;
		timestamp_storage->block_minimum_positions[block_number] = position;
	}
	else if (unlikely(position == timestamp_storage->block_minimum_positions[block_number] && 
		timestamp != timestamp_storage->block_minimum_timestamps[block_number])) {
		// Block minimum item has been changed
		__fwd_timestamp_storage_recalculate_block_minimum(timestamp_storage, block_number);
	}
}

static __rte_always_inline uint32_t fwd_timestamp_storage_get_capacity(
	const struct fwd_timestamp_storage* timestamp_storage) {
	assert(timestamp_storage != nullptr);

	return timestamp_storage->capacity;
}

static __rte_always_inline void fwd_timestamp_storage_set(
	struct fwd_timestamp_storage* timestamp_storage, uint32_t position, uint64_t timestamp) {
	assert(timestamp_storage != nullptr);

	timestamp -= timestamp_storage->timestamp_base;
	if (unlikely(timestamp >= FWD_EMPTY_TIMESTAMP))
		timestamp = FWD_EMPTY_TIMESTAMP - 1;

	__fwd_timestamp_storage_set(timestamp_storage, position, timestamp);
}

static __rte_always_inline bool fwd_timestamp_storage_remove_minimum(
	struct fwd_timestamp_storage* timestamp_storage, uint32_t* removed_position) {
	assert(timestamp_storage != nullptr);

	uint32_t minimum_block_number = __fwd_timestamp_storage_get_block_minimum_position(
		timestamp_storage->block_minimum_timestamps, timestamp_storage->block_count);
	uint64_t minimum_timestamp = timestamp_storage->block_minimum_timestamps[minimum_block_number];
	if (unlikely(minimum_timestamp == FWD_EMPTY_TIMESTAMP))
		return false;

	uint32_t block_minimum_position = timestamp_storage->block_minimum_positions[minimum_block_number];
	if (removed_position)
		*removed_position = block_minimum_position;

	__fwd_timestamp_storage_set(timestamp_storage, block_minimum_position, FWD_EMPTY_TIMESTAMP);
	return true;
}

static __rte_always_inline uint32_t fwd_timestamp_storage_remove_expired(
	struct fwd_timestamp_storage* timestamp_storage, 
	uint64_t expired_timestamp, 
	uint32_t position,
	uint32_t count, 
	uint32_t* removed_positions, 
	uint32_t* next_position) {
	assert(timestamp_storage != nullptr);

	expired_timestamp -= timestamp_storage->timestamp_base;
	if (unlikely(count == 0)) {
		if (next_position != nullptr)
			*next_position = position;

		return 0;
	}

	if (unlikely(expired_timestamp >= FWD_EMPTY_TIMESTAMP || position >= timestamp_storage->capacity)) {
		if (next_position != nullptr)
			*next_position = timestamp_storage->capacity;

		return 0;
	}

	uint32_t removed_item_count = 0;
	const __m256i vector_expired_timestamp = _mm256_set1_epi64x((long long)expired_timestamp);
	while (position < timestamp_storage->capacity && removed_item_count < count) {
		uint32_t block_number = position >> FWD_TIMESTAMP_STORAGE_BLOCK_SHIFT;
		uint32_t block_end_position = (block_number + 1) << FWD_TIMESTAMP_STORAGE_BLOCK_SHIFT;
		if (timestamp_storage->block_minimum_timestamps[block_number] > expired_timestamp) {
			position = block_end_position;
			continue;
		}

		block_end_position = RTE_MIN(block_end_position, timestamp_storage->capacity);
		bool recalculate_block_minimum = false;
		while (position < block_end_position && removed_item_count < count) {
			if (position + 4 <= block_end_position && removed_item_count + 4 <= count) {
				__m256i compare_result = _mm256_cmpgt_epi64(
					_mm256_loadu_si256((const __m256i*)&timestamp_storage->timestamps[position]),
					vector_expired_timestamp);
				int position_mask = _mm256_movemask_pd(_mm256_castsi256_pd(compare_result));
				position_mask = ~position_mask & 0xF;
				while (position_mask) {
					uint32_t removed_position = position + rte_bsf32((uint32_t)position_mask);
					timestamp_storage->timestamps[removed_position] = FWD_EMPTY_TIMESTAMP;
					if (removed_position == timestamp_storage->block_minimum_positions[block_number])
						recalculate_block_minimum = true;

					if (removed_positions != nullptr)
						removed_positions[removed_item_count] = removed_position;

					++removed_item_count;
					position_mask &= position_mask - 1;
				}

				position += 4;
				continue;
			}

			if (timestamp_storage->timestamps[position] <= expired_timestamp) {
				timestamp_storage->timestamps[position] = FWD_EMPTY_TIMESTAMP;
				if (position == timestamp_storage->block_minimum_positions[block_number])
					recalculate_block_minimum = true;

				if (removed_positions != nullptr)
					removed_positions[removed_item_count] = position;

				++removed_item_count;
			}

			++position;
		}

		if (recalculate_block_minimum)
			__fwd_timestamp_storage_recalculate_block_minimum(timestamp_storage, block_number);
	}

	if (next_position != nullptr)
		*next_position = RTE_MIN(position, timestamp_storage->capacity);

	return removed_item_count;
}

#endif /* FWD_TIMESTAMP_STORAGE_H */