#import "HookUtil.h"

#import <dlfcn.h>
#import <string.h>
#import <substrate.h>

#define kKnightyMaxHooked 96
#define kKnightyMaxDlsym 64

static void *gHookedSyms[kKnightyMaxHooked];
static int gHookedCount = 0;

static const char *gDlsymNames[kKnightyMaxDlsym];
static void *gDlsymRepls[kKnightyMaxDlsym];
static int gDlsymCount = 0;

static void *(*orig_dlsym)(void *, const char *) = NULL;

static bool KnightyAlreadyHooked(void *sym) {
    for (int i = 0; i < gHookedCount; i++) {
        if (gHookedSyms[i] == sym) return true;
    }
    return false;
}

void KnightyHookUnique(const char *name, void *replacement, void **original) {
    if (!name || !replacement) return;
    void *sym = dlsym(RTLD_DEFAULT, name);
    if (!sym) return;
    if (KnightyAlreadyHooked(sym)) return;
    if (original && *original != NULL) return;
    if (gHookedCount < kKnightyMaxHooked) {
        gHookedSyms[gHookedCount++] = sym;
    }
    MSHookFunction(sym, replacement, original);
}

void KnightyRegisterDlsym(const char *name, void *replacement) {
    if (!name || !replacement || gDlsymCount >= kKnightyMaxDlsym) return;
    gDlsymNames[gDlsymCount] = name;
    gDlsymRepls[gDlsymCount] = replacement;
    gDlsymCount++;
}

static void *replaced_dlsym(void *handle, const char *symbol) {
    if (symbol) {
        for (int i = 0; i < gDlsymCount; i++) {
            if (strcmp(symbol, gDlsymNames[i]) == 0) {
                return gDlsymRepls[i];
            }
        }
    }
    return orig_dlsym(handle, symbol);
}

void KnightyInstallDlsymHook(void) {
    KnightyHookUnique("dlsym", (void *)replaced_dlsym, (void **)&orig_dlsym);
}
