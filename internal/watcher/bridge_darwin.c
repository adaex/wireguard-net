#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOMessage.h>
#include <IOKit/pwr_mgt/IOPMLib.h>
#include <SystemConfiguration/SystemConfiguration.h>
#include <stdatomic.h>
#include <string.h>

extern void goWatcherWillSleep(void);
extern void goWatcherWake(void);
extern void goWatcherNetworkChanged(char *keysCSV);

static io_connect_t g_pwr_root = IO_OBJECT_NULL;
static _Atomic(CFRunLoopRef) g_runloop = NULL;

static void power_cb(void *refcon, io_service_t service, natural_t msg_type, void *msg_arg) {
    (void)refcon;
    (void)service;
    switch (msg_type) {
        case kIOMessageCanSystemSleep:
            IOAllowPowerChange(g_pwr_root, (intptr_t)msg_arg);
            break;
        case kIOMessageSystemWillSleep:
            goWatcherWillSleep();
            IOAllowPowerChange(g_pwr_root, (intptr_t)msg_arg);
            break;
        case kIOMessageSystemHasPoweredOn:
            goWatcherWake();
            break;
        default:
            break;
    }
}

static void sc_cb(SCDynamicStoreRef store, CFArrayRef changed_keys, void *info) {
    (void)store;
    (void)info;
    char csv[512];
    csv[0] = '\0';
    size_t pos = 0;

    if (changed_keys) {
        CFIndex count = CFArrayGetCount(changed_keys);
        for (CFIndex i = 0; i < count; i++) {
            CFTypeRef item = CFArrayGetValueAtIndex(changed_keys, i);
            if (!item || CFGetTypeID(item) != CFStringGetTypeID()) continue;
            char raw[128];
            if (!CFStringGetCString((CFStringRef)item, raw, (CFIndex)sizeof(raw), kCFStringEncodingUTF8)) {
                continue;
            }
            size_t len = strlen(raw);
            size_t need = (pos > 0 ? 1 : 0) + len;
            if (pos + need < sizeof(csv)) {
                if (pos > 0) csv[pos++] = ',';
                memcpy(csv + pos, raw, len + 1);
                pos += len;
            }
        }
    }
    goWatcherNetworkChanged(csv);
}

int wgn_run_darwin_watcher(void) {
    CFRunLoopRef rl = CFRunLoopGetCurrent();
    atomic_store(&g_runloop, rl);

    IONotificationPortRef pwr_port = NULL;
    io_object_t pwr_notifier = IO_OBJECT_NULL;
    g_pwr_root = IORegisterForSystemPower(NULL, &pwr_port, power_cb, &pwr_notifier);
    if (g_pwr_root == IO_OBJECT_NULL || !pwr_port) {
        atomic_store(&g_runloop, NULL);
        return 1;
    }
    CFRunLoopAddSource(rl, IONotificationPortGetRunLoopSource(pwr_port), kCFRunLoopCommonModes);

    SCDynamicStoreContext ctx = { 0, NULL, NULL, NULL, NULL };
    SCDynamicStoreRef sc_store = SCDynamicStoreCreate(NULL, CFSTR("local.wireguard-net-watcher"), sc_cb, &ctx);
    if (!sc_store) {
        atomic_store(&g_runloop, NULL);
        return 2;
    }

    CFStringRef raw_keys[] = {
        CFSTR("State:/Network/Global/IPv4"),
        CFSTR("State:/Network/Global/IPv6"),
    };
    CFStringRef raw_patterns[] = {
        CFSTR("State:/Network/Interface/en[0-9]+/IPv6"),
        CFSTR("State:/Network/Interface/utun[0-9]+/IPv4"),
    };
    CFArrayRef keys = CFArrayCreate(NULL, (const void **)raw_keys, 2, &kCFTypeArrayCallBacks);
    CFArrayRef patterns = CFArrayCreate(NULL, (const void **)raw_patterns, 2, &kCFTypeArrayCallBacks);
    Boolean ok = SCDynamicStoreSetNotificationKeys(sc_store, keys, patterns);
    CFRelease(keys);
    CFRelease(patterns);
    if (!ok) {
        CFRelease(sc_store);
        atomic_store(&g_runloop, NULL);
        return 3;
    }

    CFRunLoopSourceRef sc_src = SCDynamicStoreCreateRunLoopSource(NULL, sc_store, 0);
    if (!sc_src) {
        CFRelease(sc_store);
        atomic_store(&g_runloop, NULL);
        return 4;
    }
    CFRunLoopAddSource(rl, sc_src, kCFRunLoopCommonModes);
    CFRunLoopRun();

    atomic_store(&g_runloop, NULL);
    CFRelease(sc_src);
    CFRelease(sc_store);
    return 0;
}

void wgn_stop_darwin_watcher(void) {
    CFRunLoopRef rl = atomic_load(&g_runloop);
    if (rl) {
        CFRunLoopStop(rl);
    }
}
