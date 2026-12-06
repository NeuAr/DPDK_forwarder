#ifndef FWD_EAL_H
#define FWD_EAL_H

#include "fwd_init.h"

struct fwd_eal_port_names {
	char* src;
	char* dst;
};

struct fwd_eal_arguments {
	int count;
	char** list;
};

struct fwd_eal_port_names* fwd_eal_create_port_names(const struct fwd_init_config* init_config);
void fwd_eal_free_port_names(struct fwd_eal_port_names* port_names);

struct fwd_eal_arguments* fwd_eal_create_argument_list(
	const struct fwd_init_config* init_config, const struct fwd_eal_port_names* port_names, const char* program_name);
void fwd_eal_free_argument_list(struct fwd_eal_arguments* eal_arguments);

void fwd_eal_init(const struct fwd_eal_arguments* eal_arguments);

#endif /* FWD_EAL_H */