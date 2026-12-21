#import "Prefs.h"

#import <CoreFoundation/CoreFoundation.h>
#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <stdio.h>
#import <string.h>
#import <strings.h>
#import <unistd.h>

static NSDictionary *gPrefs;
static BOOL gAlwaysOff = YES;

bool KnightyCopyMainBundleId(char *out, unsigned long cap) {
    if (!out || cap < 2) return false;
    out[0] = 0;
    CFBundleRef bundle = CFBundleGetMainBundle();
    if (!bundle) return false;
    CFStringRef ident = CFBundleGetIdentifier(bundle);
    if (!ident) return false;
    return CFStringGetCString(ident, out, (CFIndex)cap, kCFStringEncodingUTF8);
}

static BOOL KnightyLooksSensitive(const char *prog, const char *bid) {
    if (prog && prog[0]) {
        if (strcasestr(prog, "InstaPay")) return YES;
        if (strcasestr(prog, "Vodafone")) return YES;
    }
    if (bid && bid[0]) {
        if (strcasestr(bid, "instapay")) return YES;
        if (strcasestr(bid, "vodafone")) return YES;
    }
    return NO;
}

static NSDictionary *KnightyDictFromPath(const char *path) {
    if (!path || !path[0]) return nil;
    NSString *nsPath = @(path);
    NSDictionary *d = [NSDictionary dictionaryWithContentsOfFile:nsPath];
    if ([d isKindOfClass:[NSDictionary class]] && d.count > 0) return d;
    return nil;
}

static NSDictionary *KnightyReadPlist(void) {
    static const char *kFixed[] = {
        "/var/mobile/Library/Preferences/com.rezi.knighty.plist",
        "/private/var/mobile/Library/Preferences/com.rezi.knighty.plist",
        "/var/jb/var/mobile/Library/Preferences/com.rezi.knighty.plist",
        "/var/jb/Library/Preferences/com.rezi.knighty.plist",
        NULL
    };
    for (int i = 0; kFixed[i]; i++) {
        NSDictionary *d = KnightyDictFromPath(kFixed[i]);
        if (d) return d;
    }

    Dl_info info = {0};
    if (dladdr((const void *)KnightyReadPlist, &info) && info.dli_fname) {
        char buf[512];
        const char *slash = strrchr(info.dli_fname, '/');
        if (slash) {
            /* .../usr/lib/TweakInject/Knighty.dylib → procursus root is 3 parents */
            size_t n = (size_t)(slash - info.dli_fname);
            if (n > 400) n = 400;
            memcpy(buf, info.dli_fname, n);
            buf[n] = 0;
            for (int up = 0; up < 3; up++) {
                char *cut = strrchr(buf, '/');
                if (!cut || cut == buf) break;
                *cut = 0;
            }
            strlcat(buf, "/var/mobile/Library/Preferences/com.rezi.knighty.plist", sizeof(buf));
            NSDictionary *d = KnightyDictFromPath(buf);
            if (d) return d;
        }
    }

    CFPreferencesAppSynchronize(CFSTR("com.rezi.knighty"));
    CFStringRef app = CFSTR("com.rezi.knighty");
    CFArrayRef keys = CFPreferencesCopyKeyList(app, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    if (!keys) return @{};
    CFDictionaryRef dict = CFPreferencesCopyMultiple(keys, app, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    CFRelease(keys);
    if (!dict) return @{};
    return CFBridgingRelease(dict);
}

static BOOL KnightyBool(NSString *key, BOOL fallback) {
    id value = gPrefs[key];
    if (!value || value == [NSNull null]) return fallback;
    return [value boolValue];
}

static BOOL KnightyAppIsSelected(NSString *bid) {
    if (bid.length == 0) return NO;
    id apps = gPrefs[@"enabledApplications"];
    if ([apps isKindOfClass:[NSArray class]]) {
        return [(NSArray *)apps containsObject:bid];
    }
    if ([apps isKindOfClass:[NSDictionary class]]) {
        id value = [(NSDictionary *)apps objectForKey:bid];
        return [value boolValue];
    }
    return NO;
}

static BOOL gActive;
static BOOL gHideFS;
static BOOL gHideDyld;
static BOOL gHideURL;
static BOOL gHidePorts;
static BOOL gHideDebug;
static BOOL gHideVPN;

static void KnightyPrefsRecompute(void);

void KnightyPrefsSetAlwaysOff(bool off) {
    gAlwaysOff = off ? YES : NO;
    KnightyPrefsRecompute();
}

static void KnightyPrefsRecompute(void) {
    gActive = NO;
    gHideFS = NO;
    gHideDyld = NO;
    gHideURL = NO;
    gHidePorts = NO;
    gHideDebug = NO;
    gHideVPN = NO;
    if (gAlwaysOff) return;
    if (!gPrefs) return;
    if (!KnightyBool(@"enabled", YES)) return;

    char bid[256] = {0};
    KnightyCopyMainBundleId(bid, sizeof(bid));
    const char *prog = getprogname();
    if (!KnightyLooksSensitive(prog, bid)) {
        if (!bid[0]) return;
        if (!KnightyAppIsSelected(@(bid))) return;
    }
    gActive = YES;
    gHideFS = KnightyBool(@"hideFilesystem", YES);
    gHideDyld = KnightyBool(@"hideDyld", YES);
    gHideURL = KnightyBool(@"hideURLSchemes", YES);
    gHidePorts = KnightyBool(@"hideFridaPorts", YES);
    gHideDebug = KnightyBool(@"hideDebugger", YES);
    gHideVPN = KnightyBool(@"hideVPN", NO);
}

void KnightyPrefsReload(void) {
    gPrefs = KnightyReadPlist() ?: @{};
    KnightyPrefsRecompute();
}

static void KnightyPrefsNotify(CFNotificationCenterRef center, void *observer, CFStringRef name, const void *object, CFDictionaryRef userInfo) {
    KnightyPrefsReload();
}

void KnightyPrefsStart(void) {
    KnightyPrefsReload();
    CFNotificationCenterAddObserver(
        CFNotificationCenterGetDarwinNotifyCenter(),
        NULL,
        KnightyPrefsNotify,
        CFSTR("com.rezi.knighty/ReloadPrefs"),
        NULL,
        CFNotificationSuspensionBehaviorDeliverImmediately
    );
}

bool KnightyIsActive(void) {
    return gActive;
}

bool KnightyHideFS(void) {
    return gHideFS;
}

bool KnightyHideDyld(void) {
    return gHideDyld;
}

bool KnightyHideURL(void) {
    return gHideURL;
}

bool KnightyHidePorts(void) {
    return gHidePorts;
}

bool KnightyHideDebug(void) {
    return gHideDebug;
}

bool KnightyHideVPN(void) {
    return gHideVPN;
}
