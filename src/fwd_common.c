#include <sys/stat.h>
#include <unistd.h>

#include <rte_branch_prediction.h>
#include <rte_errno.h>

#include "fwd_common.h"
#include "fwd_errno.h"

bool fwd_common_check_writable_directory(const char* directory_path) {
	if (unlikely(directory_path == nullptr)) {
		rte_errno = FWD_ERROR_NULL_POINTER;
		return false;
	}

	struct stat directory_metadata;
	if (unlikely(stat(directory_path, &directory_metadata) != 0)) {
		rte_errno = FWD_ERROR_DIRECTORY_NOT_EXIST;
		return false;
	}

	if (unlikely(!S_ISDIR(directory_metadata.st_mode))) {
		rte_errno = FWD_ERROR_PATH_NOT_DIRECTORY;
		return false;
	}

	if (unlikely(access(directory_path, W_OK | X_OK) != 0)) {
		rte_errno = FWD_ERROR_DIRECTORY_NOT_WRITE_ACCESS;
		return false;
	}

	return true;
}

bool fwd_common_check_readable_file(const char* file_path) {
	if (unlikely(file_path == nullptr)) {
		rte_errno = FWD_ERROR_NULL_POINTER;
		return false;
	}

	struct stat file_metadata;
	if (unlikely(stat(file_path, &file_metadata) != 0)) {
		rte_errno = FWD_ERROR_FILE_NOT_EXIST;
		return false;
	}

	if (unlikely(!S_ISREG(file_metadata.st_mode))) {
		rte_errno = FWD_ERROR_PATH_NOT_REGULAR_FILE;
		return false;
	}

	if (unlikely(access(file_path, R_OK) != 0)) {
		rte_errno = FWD_ERROR_FILE_NOT_READ_ACCESS;
		return false;
	}

	return true;
}