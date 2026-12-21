#import "HookUtil.h"
#import "Prefs.h"
#import "Rules.h"

#import <CoreFoundation/CoreFoundation.h>
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <mach-o/dyld.h>
#import <stdint.h>
#import <strings.h>
#import <substrate.h>
#import <sys/proc.h>
#import <sys/sysctl.h>
#import <sys/types.h>
#import <unistd.h>

void KnightyInstallFSHooks(void);
void KnightyInstallDyldHooks(void);
void KnightyInstallVmHooks(void);
void KnightyInstallNetHooks(void);
void KnightyInstallSyscallHooks(void);

@interface LSApplicationWorkspace : NSObject
+ (instancetype)defaultWorkspace;
- (BOOL)applicationIsInstalled:(NSString *)bundleIdentifier;
- (NSArray *)applicationsAvailableForHandlingURLScheme:(NSString *)urlScheme;
@end

static BOOL KnightySkipProcessName(const char *prog) {
    if (!prog || !prog[0]) return NO;
    if (strcasecmp(prog, "SpringBoard") == 0) return YES;
    if (strcasecmp(prog, "SplashBoard") == 0) return YES;
    if (strcasecmp(prog, "PreBoard") == 0) return YES;
    if (strcasecmp(prog, "backboardd") == 0) return YES;
    if (strcasecmp(prog, "Preferences") == 0) return YES;
    if (strcasestr(prog, "Choicy")) return YES;
    if (strcasecmp(prog, "AppStore") == 0) return YES;
    if (strcasestr(prog, "AppStore")) return YES;
    if (strcasecmp(prog, "appstored") == 0) return YES;
    if (strcasecmp(prog, "storekitd") == 0) return YES;
    if (strcasecmp(prog, "itunesstored") == 0) return YES;
    if (strcasestr(prog, "Sileo")) return YES;
    if (strcasestr(prog, "Filza")) return YES;
    if (strcasestr(prog, "Cydia")) return YES;
    if (strcasestr(prog, "frida")) return YES;
    return NO;
}

/* Choicy loads tweaks in SpringBoard / SplashBoard. Never hook those binaries. */
static BOOL KnightySkipSystemBinary(void) {
    char path[1024];
    uint32_t sz = sizeof(path);
    if (_NSGetExecutablePath(path, &sz) != 0) return NO;
    if (strstr(path, "/SpringBoard.app/")) return YES;
    if (strstr(path, "/SplashBoard.app/")) return YES;
    if (strstr(path, "/PreBoard.app/")) return YES;
    if (strstr(path, "/Preferences.app/")) return YES;
    if (strstr(path, "/System/Library/")) return YES;
    if (strstr(path, "/usr/libexec/")) return YES;
    if (strstr(path, "/usr/sbin/")) return YES;
    if (strstr(path, "/private/preboot/Cryptexes/")) return YES;
    if (strcasestr(path, "Choicy")) return YES;
    if (strcasestr(path, "Dopamine")) return YES;
    return NO;
}

static BOOL KnightyIsProtectedProcess(void) {
    if (KnightySkipProcessName(getprogname())) return YES;

    char bid[256] = {0};
    if (!KnightyCopyMainBundleId(bid, sizeof(bid))) return NO;
    if (strncasecmp(bid, "com.apple.", 10) == 0) return YES;
    if (strncasecmp(bid, "re.frida.", 9) == 0) return YES;

    static const char *skip[] = {
        "com.apple.springboard",
        "com.apple.Preferences",
        "org.coolstar.Sileo",
        "org.coolstar.sileo",
        "org.coolstar.SileoBeta",
        "org.coolstar.SileoNightly",
        "xyz.willy.Zebra",
        "com.opa334.Dopamine",
        "com.tigisoftware.Filza",
        "com.saurik.Cydia",
        "org.coolstar.SafeMode",
        NULL
    };
    for (int i = 0; skip[i]; i++) {
        if (strcasecmp(bid, skip[i]) == 0) return YES;
    }
    return NO;
}

static BOOL KnightyHideURLIfNeeded(NSURL *url) {
    if (KnightyIsProtectedProcess() || !KnightyHideURL() || !url) return NO;
    NSString *scheme = url.scheme;
    return scheme.length && KnightyShouldHideURLScheme(scheme.UTF8String);
}

static int (*orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t) = NULL;
static _Thread_local int gInSysctl;

static int replaced_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    if (gInSysctl) {
        return orig_sysctl ? orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen) : -1;
    }
    gInSysctl = 1;
    int rc = orig_sysctl ? orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen) : -1;

    if (rc == 0 && KnightyHideDebug() && oldp && oldlenp && *oldlenp >= sizeof(struct kinfo_proc)) {
        if (namelen >= 4 &&
            name[0] == CTL_KERN &&
            name[1] == KERN_PROC &&
            name[2] == KERN_PROC_PID) {
            struct kinfo_proc *kp = (struct kinfo_proc *)oldp;
            kp->kp_proc.p_flag &= ~(unsigned int)P_TRACED;
        }
    }

    gInSysctl = 0;
    return rc;
}

%group KnightyHooks

%hook NSFileManager

- (BOOL)fileExistsAtPath:(NSString *)path {
    if (KnightyIsProtectedProcess() || !KnightyHideFS()) return %orig;
    if (path && KnightyShouldHidePath(path.UTF8String)) return NO;
    return %orig;
}

- (BOOL)fileExistsAtPath:(NSString *)path isDirectory:(BOOL *)isDirectory {
    if (KnightyIsProtectedProcess() || !KnightyHideFS()) return %orig;
    if (path && KnightyShouldHidePath(path.UTF8String)) return NO;
    return %orig;
}

- (BOOL)isReadableFileAtPath:(NSString *)path {
    if (KnightyIsProtectedProcess() || !KnightyHideFS()) return %orig;
    if (path && KnightyShouldHidePath(path.UTF8String)) return NO;
    return %orig;
}

- (BOOL)isWritableFileAtPath:(NSString *)path {
    if (KnightyIsProtectedProcess() || !KnightyHideFS()) return %orig;
    if (path && KnightyShouldHidePath(path.UTF8String)) return NO;
    return %orig;
}

- (BOOL)isExecutableFileAtPath:(NSString *)path {
    if (KnightyIsProtectedProcess() || !KnightyHideFS()) return %orig;
    if (path && KnightyShouldHidePath(path.UTF8String)) return NO;
    return %orig;
}

- (NSDictionary *)attributesOfItemAtPath:(NSString *)path error:(NSError **)error {
    if (KnightyIsProtectedProcess() || !KnightyHideFS()) return %orig;
    if (path && KnightyShouldHidePath(path.UTF8String)) {
        if (error) {
            *error = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileReadNoSuchFileError userInfo:nil];
        }
        return nil;
    }
    return %orig;
}

- (NSArray<NSString *> *)contentsOfDirectoryAtPath:(NSString *)path error:(NSError **)error {
    NSArray<NSString *> *items = %orig;
    if (KnightyIsProtectedProcess() || !KnightyHideFS() || !items) return items;

    NSMutableArray<NSString *> *filtered = [NSMutableArray arrayWithCapacity:items.count];
    for (NSString *item in items) {
        NSString *full = [path stringByAppendingPathComponent:item];
        if (KnightyShouldHidePath(full.UTF8String)) continue;
        [filtered addObject:item];
    }
    return filtered;
}

%end

%hook UIApplication

- (BOOL)canOpenURL:(NSURL *)url {
    if (KnightyHideURLIfNeeded(url)) return NO;
    return %orig;
}

- (BOOL)_canOpenURL:(NSURL *)url publicURLsOnly:(BOOL)publicOnly {
    if (KnightyHideURLIfNeeded(url)) return NO;
    return %orig;
}

%end

%hook NEVPNConnection

- (NSInteger)status {
    if (!KnightyIsProtectedProcess() && KnightyHideVPN()) return 1;
    return %orig;
}

%end

%hook LSApplicationWorkspace

- (BOOL)applicationIsInstalled:(NSString *)bundleIdentifier {
    if (!KnightyIsProtectedProcess() && KnightyHideURL() &&
        bundleIdentifier.length && KnightyShouldHideBundleId(bundleIdentifier.UTF8String)) {
        return NO;
    }
    return %orig;
}

- (NSArray *)applicationsAvailableForHandlingURLScheme:(NSString *)urlScheme {
    if (!KnightyIsProtectedProcess() && KnightyHideURL() &&
        urlScheme.length && KnightyShouldHideURLScheme(urlScheme.UTF8String)) {
        return @[];
    }
    return %orig;
}

%end

%end

static Boolean (*orig_LSCanOpenURL)(CFURLRef) = NULL;

static Boolean replaced_LSCanOpenURL(CFURLRef url) {
    if (url && KnightyHideURL()) {
        CFStringRef scheme = CFURLCopyScheme(url);
        if (scheme) {
            char buf[64] = {0};
            Boolean ok = CFStringGetCString(scheme, buf, sizeof(buf), kCFStringEncodingUTF8);
            CFRelease(scheme);
            if (ok && KnightyShouldHideURLScheme(buf)) return 0;
        }
    }
    return orig_LSCanOpenURL ? orig_LSCanOpenURL(url) : 0;
}

%ctor {
    /* Banking apps (InstaPay, Ana Vodafone) scan for JB in their own +load.
       Hide hooks must be live before those initializers run — no dispatch_async.
       Never install in SpringBoard / system UI: Choicy and the boot UI hang if we do. */
    if (KnightySkipSystemBinary()) return;
    if (KnightySkipProcessName(getprogname())) return;
    if (KnightyIsProtectedProcess()) return;

    KnightyPrefsSetAlwaysOff(false);
    KnightyPrefsStart();
    if (!KnightyIsActive()) return;

    KnightyInstallDyldHooks();
    KnightyInstallVmHooks();
    KnightyInstallFSHooks();
    KnightyInstallSyscallHooks();
    KnightyInstallNetHooks();
    KnightyHookUnique("sysctl", (void *)replaced_sysctl, (void **)&orig_sysctl);
    KnightyHookUnique("_LSCanOpenURL", (void *)replaced_LSCanOpenURL, (void **)&orig_LSCanOpenURL);
    KnightyHookUnique("LSCanOpenURL", (void *)replaced_LSCanOpenURL, (void **)&orig_LSCanOpenURL);
    KnightyRegisterDlsym("_LSCanOpenURL", (void *)replaced_LSCanOpenURL);
    KnightyInstallDlsymHook();
    %init(KnightyHooks);
}
