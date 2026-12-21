#pragma once

#include <stdbool.h>
#include <sys/socket.h>

#ifdef __cplusplus
extern "C" {
#endif

bool KnightyShouldRefuseConnect(const struct sockaddr *addr, socklen_t addrlen);
void KnightyInstallNetHooks(void);

#ifdef __cplusplus
}
#endif
