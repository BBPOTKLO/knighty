#import "Rules.h"

#import <string.h>
#import <strings.h>
#import <ctype.h>

static bool KnightyContains(const char *haystack, const char *needle) {
    if (!haystack || !needle) return false;
    return strcasestr(haystack, needle) != NULL;
}

static bool KnightyHasPrefix(const char *s, const char *prefix) {
    if (!s || !prefix) return false;
    size_t n = strlen(prefix);
    return strncasecmp(s, prefix, n) == 0;
}

bool KnightyShouldHidePath(const char *path) {
    if (!path || !path[0]) return false;

    /* Let Frida load its agent/gadget from the jb root. Dasher found Frida via port 27042, not this file. */
    if (KnightyContains(path, "frida-agent") ||
        KnightyContains(path, "frida-gadget") ||
        KnightyContains(path, "FridaGadget")) {
        return false;
    }

    /* Our own prefs must stay readable from sandboxed apps. */
    if (KnightyContains(path, "com.rezi.knighty")) return false;

    /* Rootless / classic mount points */
    if (KnightyHasPrefix(path, "/var/jb")) return true;
    if (KnightyHasPrefix(path, "/private/var/jb")) return true;
    if (KnightyHasPrefix(path, "/var/LIY")) return true;
    if (KnightyHasPrefix(path, "/var/binpack")) return true;

    /* Dopamine 2/3 preboot layout (iOS 18) */
    if (KnightyContains(path, "/private/preboot/") && KnightyContains(path, "dopamine")) return true;
    if (KnightyContains(path, "/preboot/") && KnightyContains(path, "procursus")) return true;
    if (KnightyContains(path, "procursus")) return true;
    if (KnightyContains(path, "TweakInject")) return true;
    if (KnightyContains(path, "systemhook")) return true;
    if (KnightyContains(path, "basebin")) return true;
    if (KnightyContains(path, ".jbroot")) return true;

    /* Package managers / tools */
    if (KnightyContains(path, "/apt")) return true;
    if (KnightyContains(path, "/bin/bash")) return true;
    if (KnightyContains(path, "/bin/sh") && KnightyContains(path, "/jb")) return true;
    if (KnightyContains(path, "/usr/bin/ssh")) return true;
    if (KnightyContains(path, "/usr/sbin/sshd")) return true;
    if (KnightyContains(path, "/etc/apt")) return true;
    if (KnightyContains(path, "Cydia")) return true;
    if (KnightyContains(path, "Sileo")) return true;
    if (KnightyContains(path, "Zebra")) return true;
    if (KnightyContains(path, "Filza")) return true;
    if (KnightyContains(path, "substrate")) return true;
    if (KnightyContains(path, "substitute")) return true;
    if (KnightyContains(path, "ellekit")) return true;
    if (KnightyContains(path, "libhooker")) return true;
    if (KnightyContains(path, "TweakLoader")) return true;
    if (KnightyContains(path, "MobileSubstrate")) return true;
    if (KnightyContains(path, "jailbreak")) return true;

    /* Common detector probe paths */
    static const char *probes[] = {
        "/Applications/Cydia.app",
        "/Applications/Sileo.app",
        "/Applications/Filza.app",
        "/Applications/blackra1n.app",
        "/Applications/FakeCarrier.app",
        "/Applications/Icy.app",
        "/Applications/IntelliScreen.app",
        "/Applications/MxTube.app",
        "/Applications/RockApp.app",
        "/Applications/SBSettings.app",
        "/Applications/WinterBoard.app",
        "/Library/MobileSubstrate",
        "/usr/libexec/cydia",
        "/usr/libexec/sftp-server",
        "/.bootstrapped_electra",
        "/.installed_unc0ver",
        "/.installed_dopamine",
        "/jb/lzma",
        "/.cydia_no_stash",
        "/usr/share/jailbreak",
        NULL
    };

    for (int i = 0; probes[i]; i++) {
        if (KnightyHasPrefix(path, probes[i])) return true;
    }

    return false;
}

bool KnightyShouldHideDylibPath(const char *path) {
    if (!path || !path[0]) return false;
    if (KnightyShouldHidePath(path)) return true;

    static const char *needles[] = {
        "Knighty.dylib",
        "Shadow.dylib",
        "Crane",
        "Ghost",
        "Choicy",
        "ellekit",
        "libellekit",
        "systemhook",
        "TweakInject",
        "TweakLoader",
        "MobileSubstrate",
        "cycript",
        "substrate",
        "substitute",
        "hooker",
        "jailbreak",
        "libinjector",
        "libsandy",
        "libroot",
        "basebin",
        NULL
    };

    for (int i = 0; needles[i]; i++) {
        if (KnightyContains(path, needles[i])) return true;
    }

    return false;
}

bool KnightyShouldHideURLScheme(const char *scheme) {
    if (!scheme || !scheme[0]) return false;

    static const char *blocked[] = {
        "cydia",
        "sileo",
        "zbra",
        "filza",
        "undecimus",
        "activator",
        "db-tweak",
        NULL
    };

    for (int i = 0; blocked[i]; i++) {
        if (strcasecmp(scheme, blocked[i]) == 0) return true;
    }

    return false;
}

bool KnightyShouldHideBundleId(const char *bundleId) {
    if (!bundleId || !bundleId[0]) return false;

    static const char *blocked[] = {
        "org.coolstar.sileo",
        "org.coolstar.Sileo",
        "org.coolstar.SileoBeta",
        "org.coolstar.SileoNightly",
        "com.tigisoftware.filza",
        "com.tigisoftware.Filza",
        "ws.hbang.zebra",
        "xyz.willy.Zebra",
        "com.saurik.Cydia",
        "com.opa334.Dopamine",
        NULL
    };

    for (int i = 0; blocked[i]; i++) {
        if (strcasecmp(bundleId, blocked[i]) == 0) return true;
    }

    if (KnightyContains(bundleId, "sileo")) return true;
    if (KnightyContains(bundleId, "filza")) return true;
    if (KnightyContains(bundleId, "cydia")) return true;

    return false;
}
