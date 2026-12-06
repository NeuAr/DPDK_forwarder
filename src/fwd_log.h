#ifndef FWD_LOG_H
#define FWD_LOG_H

#include <rte_log.h>

#define FWD_NONE 0U
#define FWD_ERROR RTE_LOG_ERR
#define FWD_WARNING RTE_LOG_WARNING
#define FWD_INFO RTE_LOG_INFO
#define FWD_DEBUG RTE_LOG_DEBUG

#ifndef FWD_LOG_LEVEL
#define FWD_LOG_LEVEL FWD_INFO
#endif

#if FWD_LOG_LEVEL != FWD_NONE && \
	FWD_LOG_LEVEL != FWD_ERROR && \
	FWD_LOG_LEVEL != FWD_WARNING && \
	FWD_LOG_LEVEL != FWD_INFO && \
	FWD_LOG_LEVEL != FWD_DEBUG
#warning "Unknown FWD_LOG_LEVEL has been received, logging disabled"
#undef FWD_LOG_LEVEL
#define FWD_LOG_LEVEL FWD_NONE
#endif

extern int fwd_log_type;

#define RTE_LOGTYPE_FWD fwd_log_type

#if FWD_LOG_LEVEL >= FWD_ERROR
#define FWD_LOG_ERROR(...) RTE_LOG(ERR, FWD, __VA_ARGS__)
#else
#define FWD_LOG_ERROR(...) ((void)0)
#endif

#if FWD_LOG_LEVEL >= FWD_WARNING
#define FWD_LOG_WARNING(...) RTE_LOG(WARNING, FWD, __VA_ARGS__)
#else
#define FWD_LOG_WARNING(...) ((void)0)
#endif

#if FWD_LOG_LEVEL >= FWD_INFO
#define FWD_LOG_INFO(...) RTE_LOG(INFO, FWD, __VA_ARGS__)
#else
#define FWD_LOG_INFO(...) ((void)0)
#endif

#if FWD_LOG_LEVEL >= FWD_DEBUG
#define FWD_LOG_DEBUG(...) RTE_LOG(DEBUG, FWD, __VA_ARGS__)
#else
#define FWD_LOG_DEBUG(...) ((void)0)
#endif

#endif /* FWD_LOG_H */