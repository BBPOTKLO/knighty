#pragma once

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

bool KnightyShouldHidePath(const char *path);
bool KnightyShouldHideDylibPath(const char *path);
bool KnightyShouldHideURLScheme(const char *scheme);
bool KnightyShouldHideBundleId(const char *bundleId);

#ifdef __cplusplus
}
#endif
