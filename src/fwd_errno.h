#ifndef FWD_ERRNO_H
#define FWD_ERRNO_H

#include <stdint.h>

#include <rte_errno.h>

#define FWD_SAFE_RTE_ERRNO(...) \
	do { \
		const int32_t __fwd_current_rte_errno = rte_errno; \
		__VA_ARGS__; \
		rte_errno = __fwd_current_rte_errno; \
	} while (0)

#define FWD_ERRORS(FWD_ERROR) \
	FWD_ERROR(FWD_ERROR_VALUE_NOT_POWER_OF_2, "Value is not a power of 2") \
	FWD_ERROR(FWD_ERROR_CONVERTING_VALUE_TO_POWER_OF_2, "Error converting the value to a power of 2") \
	FWD_ERROR(FWD_ERROR_MEMORY_ALLOCATION, "Error during a memory allocation") \
	FWD_ERROR(FWD_ERROR_CAPACITY_IS_INCORRECT, "Capacity is incorrect") \
	FWD_ERROR(FWD_ERROR_CAPACITY_IS_MORE_THAN_AVAILABLE, "Capacity is more than available") \
	FWD_ERROR(FWD_ERROR_FILLING_RING, "Error during filling a ring") \
	FWD_ERROR(FWD_ERROR_INITIALIZATION_BITMAP, "Error during an initialization of a bitmap") \
	FWD_ERROR(FWD_ERROR_INITIALIZATION_FLOW_INDEX, "Error during an initialization of a flow index") \
	FWD_ERROR(FWD_ERROR_NULL_POINTER, "Pointer is null") \
	FWD_ERROR(FWD_ERROR_DIRECTORY_NOT_EXIST, "Directory doesn't exist") \
	FWD_ERROR(FWD_ERROR_PATH_NOT_DIRECTORY, "Path isn't a directory") \
	FWD_ERROR(FWD_ERROR_DIRECTORY_NOT_WRITE_ACCESS, "There is no write access to the directory") \
	FWD_ERROR(FWD_ERROR_FILE_NOT_EXIST, "File doesn't exist") \
	FWD_ERROR(FWD_ERROR_PATH_NOT_REGULAR_FILE, "Path isn't a regular file") \
	FWD_ERROR(FWD_ERROR_FILE_NOT_READ_ACCESS, "There is no read access to the file")

enum : int32_t {
	FWD_MIN_ERRNO = RTE_MAX_ERRNO + 1,
#define FWD_ERROR(error_name, error_message) error_name,
	FWD_ERRORS(FWD_ERROR)
#undef FWD_ERROR
	FWD_MAX_ERRNO
};

const char* fwd_strerror(int32_t error_number);

#endif /* FWD_ERRNO_H */