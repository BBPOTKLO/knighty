#pragma once

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

void KnightyPrefsStart(void);
void KnightyPrefsReload(void);
void KnightyPrefsSetAlwaysOff(bool off);

bool KnightyCopyMainBundleId(char *out, unsigned long cap);

bool KnightyIsActive(void);
bool KnightyHideFS(void);
bool KnightyHideDyld(void);
bool KnightyHideURL(void);
bool KnightyHidePorts(void);
bool KnightyHideDebug(void);
bool KnightyHideVPN(void);

#ifdef __cplusplus
}
#endif
