#pragma once

#ifdef __cplusplus
extern "C" {
#endif

void KnightyHookUnique(const char *name, void *replacement, void **original);
void KnightyRegisterDlsym(const char *name, void *replacement);
void KnightyInstallDlsymHook(void);

#ifdef __cplusplus
}
#endif
