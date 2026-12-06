#include <rte_log.h>

#include "fwd_log.h"

#if FWD_LOG_LEVEL == FWD_NONE
int fwd_log_type;
#elif FWD_LOG_LEVEL >= FWD_DEBUG
RTE_LOG_REGISTER(fwd_log_type, fwd, DEBUG);
#elif FWD_LOG_LEVEL >= FWD_INFO
RTE_LOG_REGISTER(fwd_log_type, fwd, INFO);
#elif FWD_LOG_LEVEL >= FWD_WARNING
RTE_LOG_REGISTER(fwd_log_type, fwd, WARNING);
#else
RTE_LOG_REGISTER(fwd_log_type, fwd, ERR);
#endif