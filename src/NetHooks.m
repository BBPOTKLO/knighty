#import "HookUtil.h"
#import "NetHooks.h"
#import "Prefs.h"

#import <CFNetwork/CFNetwork.h>
#import <Foundation/Foundation.h>
#import <Network/Network.h>
#import <SystemConfiguration/SystemConfiguration.h>
#import <arpa/inet.h>
#import <dlfcn.h>
#import <errno.h>
#import <ifaddrs.h>
#import <netinet/in.h>
#import <string.h>
#import <strings.h>
#import <substrate.h>
#import <sys/socket.h>

static int (*orig_connect)(int, const struct sockaddr *, socklen_t) = NULL;
static int (*orig_connect_nocancel)(int, const struct sockaddr *, socklen_t) = NULL;
static int (*orig___connect)(int, const struct sockaddr *, socklen_t) = NULL;
static int (*orig_getifaddrs)(struct ifaddrs **) = NULL;
static CFDictionaryRef (*orig_CFNetworkCopySystemProxySettings)(void) = NULL;
static CFDictionaryRef (*orig_SCDynamicStoreCopyProxies)(SCDynamicStoreRef) = NULL;
static bool (*orig_nw_path_uses_interface_type)(nw_path_t, nw_interface_type_t) = NULL;

static bool KnightyIsFridaPort(uint16_t host_port) {
    return host_port == 27042 || host_port == 27043;
}

static bool KnightyIsLocalIPv4(in_addr_t ip) {
    return ip == htonl(INADDR_LOOPBACK) || ip == htonl(INADDR_ANY);
}

static bool KnightyIsLocalIPv6(const struct in6_addr *ip) {
    if (!ip) return false;
    if (IN6_IS_ADDR_LOOPBACK(ip) || IN6_IS_ADDR_UNSPECIFIED(ip)) return true;
    if (IN6_IS_ADDR_V4MAPPED(ip)) {
        in_addr_t v4;
        memcpy(&v4, &ip->s6_addr[12], sizeof(v4));
        return KnightyIsLocalIPv4(v4);
    }
    return false;
}

bool KnightyShouldRefuseConnect(const struct sockaddr *addr, socklen_t addrlen) {
    if (!addr) return false;

    if (addr->sa_family == AF_INET && addrlen >= (socklen_t)sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *in = (const struct sockaddr_in *)addr;
        if (!KnightyIsFridaPort(ntohs(in->sin_port))) return false;
        return KnightyIsLocalIPv4(in->sin_addr.s_addr);
    }

    if (addr->sa_family == AF_INET6 && addrlen >= (socklen_t)sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)addr;
        if (!KnightyIsFridaPort(ntohs(in6->sin6_port))) return false;
        return KnightyIsLocalIPv6(&in6->sin6_addr);
    }

    return false;
}

static bool KnightyIsVPNInterfaceName(const char *name) {
    if (!name || !name[0]) return false;
    if (strncmp(name, "utun", 4) == 0) return true;
    if (strncmp(name, "ipsec", 5) == 0) return true;
    if (strncmp(name, "ppp", 3) == 0) return true;
    if (strncmp(name, "tap", 3) == 0) return true;
    if (strncmp(name, "tun", 3) == 0) return true;
    return false;
}

// Darwin getifaddrs is one malloc. Do not free or unlink nodes — that aborts in
// if_nametoindex / Network.framework with POINTER_BEING_FREED_WAS_NOT_ALLOCATED.
// Overwrite the name in place so scanners miss utun/ipsec.
static void KnightyCloakVPNIfaddrs(struct ifaddrs *head) {
    for (struct ifaddrs *cur = head; cur; cur = cur->ifa_next) {
        char *name = cur->ifa_name;
        if (!KnightyIsVPNInterfaceName(name)) continue;
        size_t n = strlen(name);
        if (n < 3) continue;
        memcpy(name, "en0", 3);
        memset(name + 3, 0, n - 3);
    }
}

static CFDictionaryRef KnightyFilterProxySettings(CFDictionaryRef orig) {
    if (!orig) return NULL;
    if (!KnightyHideVPN()) return orig;

    NSDictionary *src = (__bridge NSDictionary *)orig;
    NSMutableDictionary *out = [src mutableCopy];
    id scoped = out[@"__SCOPED__"];
    if ([scoped isKindOfClass:[NSDictionary class]]) {
        NSMutableDictionary *filtered = [NSMutableDictionary dictionary];
        [(NSDictionary *)scoped enumerateKeysAndObjectsUsingBlock:^(id key, id obj, BOOL *stop) {
            (void)stop;
            NSString *name = [key isKindOfClass:[NSString class]] ? (NSString *)key : [key description];
            if (KnightyIsVPNInterfaceName(name.UTF8String)) return;
            if (key) filtered[key] = obj;
        }];
        out[@"__SCOPED__"] = filtered;
    }
    CFRelease(orig);
    return CFBridgingRetain(out);
}

static int replaced_connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    if (KnightyHidePorts() && KnightyShouldRefuseConnect(addr, addrlen)) {
        errno = ECONNREFUSED;
        return -1;
    }
    return orig_connect(sockfd, addr, addrlen);
}

static int replaced_connect_nocancel(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    if (KnightyHidePorts() && KnightyShouldRefuseConnect(addr, addrlen)) {
        errno = ECONNREFUSED;
        return -1;
    }
    return orig_connect_nocancel(sockfd, addr, addrlen);
}

static int replaced___connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    if (KnightyHidePorts() && KnightyShouldRefuseConnect(addr, addrlen)) {
        errno = ECONNREFUSED;
        return -1;
    }
    return orig___connect(sockfd, addr, addrlen);
}

static int replaced_getifaddrs(struct ifaddrs **ifap) {
    if (!orig_getifaddrs) {
        errno = ENOSYS;
        return -1;
    }
    int rc = orig_getifaddrs(ifap);
    if (rc == 0 && ifap && *ifap && KnightyHideVPN()) {
        KnightyCloakVPNIfaddrs(*ifap);
    }
    return rc;
}

static CFDictionaryRef replaced_CFNetworkCopySystemProxySettings(void) {
    if (!orig_CFNetworkCopySystemProxySettings) return NULL;
    return KnightyFilterProxySettings(orig_CFNetworkCopySystemProxySettings());
}

static CFDictionaryRef replaced_SCDynamicStoreCopyProxies(SCDynamicStoreRef store) {
    if (!orig_SCDynamicStoreCopyProxies) return NULL;
    return KnightyFilterProxySettings(orig_SCDynamicStoreCopyProxies(store));
}

static bool replaced_nw_path_uses_interface_type(nw_path_t path, nw_interface_type_t type) {
    if (KnightyHideVPN() && type == nw_interface_type_other) return false;
    if (!orig_nw_path_uses_interface_type) return false;
    return orig_nw_path_uses_interface_type(path, type);
}

void KnightyInstallNetHooks(void) {
    KnightyHookUnique("connect", (void *)replaced_connect, (void **)&orig_connect);
    KnightyHookUnique("connect$NOCANCEL", (void *)replaced_connect_nocancel, (void **)&orig_connect_nocancel);
    KnightyHookUnique("__connect", (void *)replaced___connect, (void **)&orig___connect);

    KnightyHookUnique("getifaddrs", (void *)replaced_getifaddrs, (void **)&orig_getifaddrs);
    KnightyHookUnique("CFNetworkCopySystemProxySettings", (void *)replaced_CFNetworkCopySystemProxySettings, (void **)&orig_CFNetworkCopySystemProxySettings);
    KnightyHookUnique("SCDynamicStoreCopyProxies", (void *)replaced_SCDynamicStoreCopyProxies, (void **)&orig_SCDynamicStoreCopyProxies);
    KnightyHookUnique("nw_path_uses_interface_type", (void *)replaced_nw_path_uses_interface_type, (void **)&orig_nw_path_uses_interface_type);

    KnightyRegisterDlsym("connect", (void *)replaced_connect);
    KnightyRegisterDlsym("connect$NOCANCEL", (void *)replaced_connect_nocancel);
    KnightyRegisterDlsym("__connect", (void *)replaced___connect);
    KnightyRegisterDlsym("getifaddrs", (void *)replaced_getifaddrs);
    KnightyRegisterDlsym("CFNetworkCopySystemProxySettings", (void *)replaced_CFNetworkCopySystemProxySettings);
    KnightyRegisterDlsym("SCDynamicStoreCopyProxies", (void *)replaced_SCDynamicStoreCopyProxies);
    KnightyRegisterDlsym("nw_path_uses_interface_type", (void *)replaced_nw_path_uses_interface_type);
}
