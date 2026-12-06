#include <stdint.h>

#include <rte_errno.h>

#include "fwd_errno.h"

static const char* const fwd_errors[] = {
	[0] = "Unknown error",
#define FWD_ERROR(error_name, error_message) [(error_name) - FWD_MIN_ERRNO] = error_message,
	FWD_ERRORS(FWD_ERROR)
#undef FWD_ERROR
};

static_assert(sizeof(fwd_errors) > 0);
static_assert((sizeof(fwd_errors) / sizeof(fwd_errors[0])) == FWD_MAX_ERRNO - FWD_MIN_ERRNO);

const char* fwd_strerror(int32_t error_number) {
	if (error_number == INT32_MIN)
		return fwd_errors[0];

	if (error_number < 0)
		error_number = -error_number;

	if (error_number > FWD_MIN_ERRNO && error_number < FWD_MAX_ERRNO) {
		const char* error_message = fwd_errors[error_number - FWD_MIN_ERRNO];
		if (error_message != nullptr)
			return error_message;
	}

	return rte_strerror(error_number);
}