#import "HookUtil.h"
#import "NetHooks.h"
#import "Prefs.h"
#import "Rules.h"

#import <dlfcn.h>
#import <errno.h>
#import <substrate.h>
#import <sys/syscall.h>
#import <unistd.h>

static int (*orig_syscall)(int, long, long, long, long, long, long, long, long) = NULL;

static int KnightySyscallPath(int number, long a1, long a2) {
    const char *path = NULL;
    switch (number) {
        case SYS_access:
        case SYS_open:
#ifdef SYS_stat
        case SYS_stat:
#endif
#ifdef SYS_lstat
        case SYS_lstat:
#endif
#ifdef SYS_stat64
        case SYS_stat64:
#endif
#ifdef SYS_lstat64
        case SYS_lstat64:
#endif
#ifdef SYS_getattrlist
        case SYS_getattrlist:
#endif
#ifdef SYS_statfs
        case SYS_statfs:
#endif
#ifdef SYS_statfs64
        case SYS_statfs64:
#endif
#ifdef SYS_open_nocancel
        case SYS_open_nocancel:
#endif
#ifdef SYS_access_extended
        case SYS_access_extended:
#endif
            path = (const char *)a1;
            break;
#ifdef SYS_openat
        case SYS_openat:
#endif
#ifdef SYS_openat_nocancel
        case SYS_openat_nocancel:
#endif
#ifdef SYS_faccessat
        case SYS_faccessat:
#endif
#ifdef SYS_fstatat
        case SYS_fstatat:
#endif
#ifdef SYS_fstatat64
        case SYS_fstatat64:
#endif
#ifdef SYS_getattrlistat
        case SYS_getattrlistat:
#endif
            path = (const char *)a2;
            break;
        default:
            return 0;
    }

    if (path && KnightyHideFS() && KnightyShouldHidePath(path)) {
        errno = ENOENT;
        return -1;
    }
    return 0;
}

static int replaced_syscall(int number, long a1, long a2, long a3, long a4, long a5, long a6, long a7, long a8) {
    if (KnightySyscallPath(number, a1, a2) < 0) return -1;

#ifdef SYS_connect
    if (number == SYS_connect && KnightyHidePorts() &&
        KnightyShouldRefuseConnect((const struct sockaddr *)a2, (socklen_t)a3)) {
        errno = ECONNREFUSED;
        return -1;
    }
#endif
#ifdef SYS_connect_nocancel
    if (number == SYS_connect_nocancel && KnightyHidePorts() &&
        KnightyShouldRefuseConnect((const struct sockaddr *)a2, (socklen_t)a3)) {
        errno = ECONNREFUSED;
        return -1;
    }
#endif

    return orig_syscall(number, a1, a2, a3, a4, a5, a6, a7, a8);
}

void KnightyInstallSyscallHooks(void) {
    KnightyHookUnique("syscall", (void *)replaced_syscall, (void **)&orig_syscall);
    KnightyRegisterDlsym("syscall", (void *)replaced_syscall);
}
