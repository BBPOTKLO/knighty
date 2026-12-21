#import "HookUtil.h"
#import "Prefs.h"
#import "Rules.h"

#import <stdbool.h>
#import <stdint.h>
#import <string.h>
#import <unistd.h>
#import <mach/mach.h>
#import <mach/vm_map.h>
#import <mach/vm_region.h>
#import <mach/vm_types.h>

/* iOS SDK marks mach_vm.h unsupported; the symbols still exist in libsystem_kernel. */
kern_return_t mach_vm_region(vm_map_t target, mach_vm_address_t *address, mach_vm_size_t *size, vm_region_flavor_t flavor, vm_region_info_t info, mach_msg_type_number_t *infoCnt, mach_port_t *object_name);
kern_return_t mach_vm_region_recurse(vm_map_t target, mach_vm_address_t *address, mach_vm_size_t *size, natural_t *nesting_depth, vm_region_recurse_info_t info, mach_msg_type_number_t *infoCnt);
kern_return_t mach_vm_read(vm_map_t target, mach_vm_address_t address, mach_vm_size_t size, vm_offset_t *data, mach_msg_type_number_t *dataCnt);
kern_return_t mach_vm_read_overwrite(vm_map_t target, mach_vm_address_t address, mach_vm_size_t size, mach_vm_address_t data, mach_vm_size_t *outsize);
int proc_regionfilename(int pid, uint64_t address, void *buffer, uint32_t buffersize);
int proc_pidinfo(int pid, int flavor, uint64_t arg, void *buffer, int buffersize);

#ifndef PROC_PIDREGIONPATHINFO
#define PROC_PIDREGIONPATHINFO 8
#endif
#ifndef PROC_PIDREGIONPATHINFO2
#define PROC_PIDREGIONPATHINFO2 23
#endif
#ifndef PROC_PIDREGIONPATHINFO3
#define PROC_PIDREGIONPATHINFO3 19
#endif
#ifndef PROC_PIDREGIONINFO
#define PROC_PIDREGIONINFO 7
#endif

static kern_return_t (*orig_mach_vm_region)(
    vm_map_t, mach_vm_address_t *, mach_vm_size_t *, vm_region_flavor_t,
    vm_region_info_t, mach_msg_type_number_t *, mach_port_t *
) = NULL;
static kern_return_t (*orig_mach_vm_region_recurse)(
    vm_map_t, mach_vm_address_t *, mach_vm_size_t *, natural_t *,
    vm_region_recurse_info_t, mach_msg_type_number_t *
) = NULL;
static kern_return_t (*orig_vm_region)(
    vm_map_t, vm_address_t *, vm_size_t *, vm_region_flavor_t,
    vm_region_info_t, mach_msg_type_number_t *, mach_port_t *
) = NULL;
static kern_return_t (*orig_vm_region_64)(
    vm_map_t, vm_address_t *, vm_size_t *, vm_region_flavor_t,
    vm_region_info_t, mach_msg_type_number_t *, mach_port_t *
) = NULL;
static kern_return_t (*orig_mach_vm_read)(
    vm_map_t, mach_vm_address_t, mach_vm_size_t, vm_offset_t *, mach_msg_type_number_t *
) = NULL;
static kern_return_t (*orig_mach_vm_read_overwrite)(
    vm_map_t, mach_vm_address_t, mach_vm_size_t, mach_vm_address_t, mach_vm_size_t *
) = NULL;
static int (*orig_proc_regionfilename)(int, uint64_t, void *, uint32_t) = NULL;
static int (*orig_proc_pidinfo)(int, int, uint64_t, void *, int) = NULL;

static int KnightyPidForTask(vm_map_t task) {
    int pid = 0;
    if (pid_for_task(task, &pid) == KERN_SUCCESS && pid > 0) return pid;
    if (task == mach_task_self()) return getpid();
    return 0;
}

static bool KnightyCopyRegionPath(vm_map_t task, mach_vm_address_t addr, char *out, size_t cap) {
    if (!out || cap == 0) return false;
    out[0] = 0;
    if (!orig_proc_regionfilename) return false;
    int pid = KnightyPidForTask(task);
    if (pid <= 0) return false;
    int n = orig_proc_regionfilename(pid, (uint64_t)addr, out, (uint32_t)cap);
    if (n <= 0) {
        out[0] = 0;
        return true;
    }
    if ((size_t)n >= cap) out[cap - 1] = 0;
    else out[n] = 0;
    return true;
}

static vm_prot_t KnightyProtFromInfo(vm_region_flavor_t flavor, vm_region_info_t info) {
    if (!info) return 0;
    switch (flavor) {
        case VM_REGION_BASIC_INFO_64:
            return ((vm_region_basic_info_64_t)info)->protection;
        case VM_REGION_BASIC_INFO:
            return ((vm_region_basic_info_t)info)->protection;
        case VM_REGION_EXTENDED_INFO:
            return ((vm_region_extended_info_t)info)->protection;
        default:
            return 0;
    }
}

static bool KnightyShouldSkipRegion(vm_map_t task, mach_vm_address_t addr, mach_vm_size_t size, vm_prot_t prot) {
    if (!KnightyHideDyld()) return false;

    char path[1024];
    if (!KnightyCopyRegionPath(task, addr, path, sizeof(path))) return false;
    if (path[0]) return KnightyShouldHideDylibPath(path);

    /* Nameless r-x stubs: ElleKit trampoline pages. Keep the size cap so app JIT heaps stay visible. */
    if ((prot & VM_PROT_EXECUTE) && size > 0 && size <= ((mach_vm_size_t)vm_page_size * 2)) {
        return true;
    }
    return false;
}

static bool KnightyAddressHidden(vm_map_t task, mach_vm_address_t addr) {
    if (!KnightyHideDyld()) return false;
    char path[1024];
    if (!KnightyCopyRegionPath(task, addr, path, sizeof(path))) return false;
    if (path[0]) return KnightyShouldHideDylibPath(path);
    return false;
}

static kern_return_t replaced_mach_vm_region(
    vm_map_t task,
    mach_vm_address_t *address,
    mach_vm_size_t *size,
    vm_region_flavor_t flavor,
    vm_region_info_t info,
    mach_msg_type_number_t *infoCnt,
    mach_port_t *object_name
) {
    if (!orig_mach_vm_region || !address || !size || !infoCnt) {
        return orig_mach_vm_region ? orig_mach_vm_region(task, address, size, flavor, info, infoCnt, object_name) : KERN_FAILURE;
    }

    mach_msg_type_number_t requested = *infoCnt;
    for (int hop = 0; hop < 48; hop++) {
        *infoCnt = requested;
        kern_return_t kr = orig_mach_vm_region(task, address, size, flavor, info, infoCnt, object_name);
        if (kr != KERN_SUCCESS) return kr;
        if (!KnightyShouldSkipRegion(task, *address, *size, KnightyProtFromInfo(flavor, info))) return kr;

        mach_vm_address_t next = *address + *size;
        if (next <= *address) return kr;
        *address = next;
    }
    return orig_mach_vm_region(task, address, size, flavor, info, infoCnt, object_name);
}

static kern_return_t replaced_mach_vm_region_recurse(
    vm_map_t task,
    mach_vm_address_t *address,
    mach_vm_size_t *size,
    natural_t *nesting_depth,
    vm_region_recurse_info_t info,
    mach_msg_type_number_t *infoCnt
) {
    if (!orig_mach_vm_region_recurse || !address || !size || !infoCnt) {
        return orig_mach_vm_region_recurse
            ? orig_mach_vm_region_recurse(task, address, size, nesting_depth, info, infoCnt)
            : KERN_FAILURE;
    }

    mach_msg_type_number_t requested = *infoCnt;
    natural_t depth = nesting_depth ? *nesting_depth : 0;
    for (int hop = 0; hop < 48; hop++) {
        *infoCnt = requested;
        if (nesting_depth) *nesting_depth = depth;
        kern_return_t kr = orig_mach_vm_region_recurse(task, address, size, nesting_depth, info, infoCnt);
        if (kr != KERN_SUCCESS) return kr;

        vm_prot_t prot = 0;
        if (info && *infoCnt >= VM_REGION_SUBMAP_INFO_COUNT_64) {
            prot = ((vm_region_submap_info_64_t)info)->protection;
        }
        if (!KnightyShouldSkipRegion(task, *address, *size, prot)) return kr;

        mach_vm_address_t next = *address + *size;
        if (next <= *address) return kr;
        *address = next;
    }
    return orig_mach_vm_region_recurse(task, address, size, nesting_depth, info, infoCnt);
}

static kern_return_t replaced_vm_region(
    vm_map_t task,
    vm_address_t *address,
    vm_size_t *size,
    vm_region_flavor_t flavor,
    vm_region_info_t info,
    mach_msg_type_number_t *infoCnt,
    mach_port_t *object_name
) {
    if (!address || !size || !infoCnt) {
        return orig_vm_region ? orig_vm_region(task, address, size, flavor, info, infoCnt, object_name) : KERN_FAILURE;
    }
    if (orig_mach_vm_region) {
        mach_vm_address_t addr = *address;
        mach_vm_size_t sz = *size;
        kern_return_t kr = replaced_mach_vm_region(task, &addr, &sz, flavor, info, infoCnt, object_name);
        *address = (vm_address_t)addr;
        *size = (vm_size_t)sz;
        return kr;
    }
    if (!orig_vm_region) return KERN_FAILURE;
    mach_msg_type_number_t requested = *infoCnt;
    for (int hop = 0; hop < 48; hop++) {
        *infoCnt = requested;
        kern_return_t kr = orig_vm_region(task, address, size, flavor, info, infoCnt, object_name);
        if (kr != KERN_SUCCESS) return kr;
        if (!KnightyShouldSkipRegion(task, *address, *size, KnightyProtFromInfo(flavor, info))) return kr;
        vm_address_t next = *address + *size;
        if (next <= *address) return kr;
        *address = next;
    }
    return orig_vm_region(task, address, size, flavor, info, infoCnt, object_name);
}

static kern_return_t replaced_vm_region_64(
    vm_map_t task,
    vm_address_t *address,
    vm_size_t *size,
    vm_region_flavor_t flavor,
    vm_region_info_t info,
    mach_msg_type_number_t *infoCnt,
    mach_port_t *object_name
) {
    if (!address || !size || !infoCnt) {
        return orig_vm_region_64 ? orig_vm_region_64(task, address, size, flavor, info, infoCnt, object_name) : KERN_FAILURE;
    }
    if (orig_mach_vm_region) {
        mach_vm_address_t addr = *address;
        mach_vm_size_t sz = *size;
        kern_return_t kr = replaced_mach_vm_region(task, &addr, &sz, flavor, info, infoCnt, object_name);
        *address = (vm_address_t)addr;
        *size = (vm_size_t)sz;
        return kr;
    }
    if (!orig_vm_region_64) return KERN_FAILURE;
    mach_msg_type_number_t requested = *infoCnt;
    for (int hop = 0; hop < 48; hop++) {
        *infoCnt = requested;
        kern_return_t kr = orig_vm_region_64(task, address, size, flavor, info, infoCnt, object_name);
        if (kr != KERN_SUCCESS) return kr;
        if (!KnightyShouldSkipRegion(task, *address, *size, KnightyProtFromInfo(flavor, info))) return kr;
        vm_address_t next = *address + *size;
        if (next <= *address) return kr;
        *address = next;
    }
    return orig_vm_region_64(task, address, size, flavor, info, infoCnt, object_name);
}

static kern_return_t replaced_mach_vm_read(
    vm_map_t task,
    mach_vm_address_t address,
    mach_vm_size_t size,
    vm_offset_t *data,
    mach_msg_type_number_t *data_cnt
) {
    if (KnightyAddressHidden(task, address)) return KERN_INVALID_ADDRESS;
    return orig_mach_vm_read ? orig_mach_vm_read(task, address, size, data, data_cnt) : KERN_FAILURE;
}

static kern_return_t replaced_mach_vm_read_overwrite(
    vm_map_t task,
    mach_vm_address_t address,
    mach_vm_size_t size,
    mach_vm_address_t data,
    mach_vm_size_t *outsize
) {
    if (KnightyAddressHidden(task, address)) return KERN_INVALID_ADDRESS;
    return orig_mach_vm_read_overwrite
        ? orig_mach_vm_read_overwrite(task, address, size, data, outsize)
        : KERN_FAILURE;
}

static int replaced_proc_regionfilename(int pid, uint64_t address, void *buffer, uint32_t buffersize) {
    int n = orig_proc_regionfilename ? orig_proc_regionfilename(pid, address, buffer, buffersize) : 0;
    if (n > 0 && buffer && KnightyHideDyld()) {
        char tmp[1024];
        size_t cpy = (size_t)n < sizeof(tmp) - 1 ? (size_t)n : sizeof(tmp) - 1;
        memcpy(tmp, buffer, cpy);
        tmp[cpy] = 0;
        if (KnightyShouldHideDylibPath(tmp)) return 0;
    }
    return n;
}

static int replaced_proc_pidinfo(int pid, int flavor, uint64_t arg, void *buffer, int buffersize) {
    if (KnightyHideDyld() && (
            flavor == PROC_PIDREGIONPATHINFO ||
            flavor == PROC_PIDREGIONPATHINFO2 ||
            flavor == PROC_PIDREGIONPATHINFO3 ||
            flavor == PROC_PIDREGIONINFO
        )) {
        char path[1024];
        if (orig_proc_regionfilename) {
            int n = orig_proc_regionfilename(pid, arg, path, sizeof(path));
            if (n > 0) {
                if ((size_t)n >= sizeof(path)) path[sizeof(path) - 1] = 0;
                else path[n] = 0;
                if (KnightyShouldHideDylibPath(path)) return 0;
            }
        }
    }
    return orig_proc_pidinfo ? orig_proc_pidinfo(pid, flavor, arg, buffer, buffersize) : 0;
}

void KnightyInstallVmHooks(void) {
    KnightyHookUnique("proc_regionfilename", (void *)replaced_proc_regionfilename, (void **)&orig_proc_regionfilename);
    KnightyHookUnique("proc_pidinfo", (void *)replaced_proc_pidinfo, (void **)&orig_proc_pidinfo);
    KnightyHookUnique("mach_vm_region", (void *)replaced_mach_vm_region, (void **)&orig_mach_vm_region);
    KnightyHookUnique("mach_vm_region_recurse", (void *)replaced_mach_vm_region_recurse, (void **)&orig_mach_vm_region_recurse);
    KnightyHookUnique("vm_region", (void *)replaced_vm_region, (void **)&orig_vm_region);
    KnightyHookUnique("vm_region_64", (void *)replaced_vm_region_64, (void **)&orig_vm_region_64);
    KnightyHookUnique("mach_vm_read", (void *)replaced_mach_vm_read, (void **)&orig_mach_vm_read);
    KnightyHookUnique("mach_vm_read_overwrite", (void *)replaced_mach_vm_read_overwrite, (void **)&orig_mach_vm_read_overwrite);

    KnightyRegisterDlsym("proc_regionfilename", (void *)replaced_proc_regionfilename);
    KnightyRegisterDlsym("proc_pidinfo", (void *)replaced_proc_pidinfo);
    KnightyRegisterDlsym("mach_vm_region", (void *)replaced_mach_vm_region);
    KnightyRegisterDlsym("mach_vm_region_recurse", (void *)replaced_mach_vm_region_recurse);
    KnightyRegisterDlsym("vm_region", (void *)replaced_vm_region);
    KnightyRegisterDlsym("vm_region_64", (void *)replaced_vm_region_64);
    KnightyRegisterDlsym("mach_vm_read", (void *)replaced_mach_vm_read);
    KnightyRegisterDlsym("mach_vm_read_overwrite", (void *)replaced_mach_vm_read_overwrite);
}
