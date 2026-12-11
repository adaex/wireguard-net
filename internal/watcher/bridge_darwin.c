#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOMessage.h>
#include <IOKit/pwr_mgt/IOPMLib.h>
#include <SystemConfiguration/SystemConfiguration.h>
#include <pthread.h>
#include <string.h>

extern void goWatcherWillSleep(void);
extern void goWatcherWake(void);
extern void goWatcherNetworkChanged(char *keysCSV);

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static CFRunLoopRef g_runloop = NULL;
static CFRunLoopSourceRef g_stop_src = NULL;
static int g_stop_requested = 0;
static io_connect_t g_pwr_root = IO_OBJECT_NULL;

static void stop_src_cb(void *info) {
    (void)info;
    pthread_mutex_lock(&g_mu);
    int stop = g_stop_requested;
    pthread_mutex_unlock(&g_mu);
    if (stop) {
        CFRunLoopStop(CFRunLoopGetCurrent());
    }
}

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
    int rc = 0;
    CFRunLoopRef rl = CFRunLoopGetCurrent();
    IONotificationPortRef pwr_port = NULL;
    io_object_t pwr_notifier = IO_OBJECT_NULL;
    CFRunLoopSourceRef pwr_src = NULL;
    SCDynamicStoreRef sc_store = NULL;
    CFRunLoopSourceRef sc_src = NULL;
    CFRunLoopSourceRef stop_src = NULL;

    pthread_mutex_lock(&g_mu);
    if (g_stop_requested) {
        pthread_mutex_unlock(&g_mu);
        return 0;
    }
    pthread_mutex_unlock(&g_mu);

    CFRunLoopSourceContext stop_ctx;
    memset(&stop_ctx, 0, sizeof(stop_ctx));
    stop_ctx.perform = stop_src_cb;
    stop_src = CFRunLoopSourceCreate(NULL, 0, &stop_ctx);
    if (!stop_src) {
        return 5;
    }
    CFRunLoopAddSource(rl, stop_src, kCFRunLoopCommonModes);

    g_pwr_root = IORegisterForSystemPower(NULL, &pwr_port, power_cb, &pwr_notifier);
    if (g_pwr_root == IO_OBJECT_NULL || !pwr_port) {
        rc = 1;
        goto cleanup;
    }
    pwr_src = IONotificationPortGetRunLoopSource(pwr_port);
    CFRunLoopAddSource(rl, pwr_src, kCFRunLoopCommonModes);

    SCDynamicStoreContext ctx = { 0, NULL, NULL, NULL, NULL };
    sc_store = SCDynamicStoreCreate(NULL, CFSTR("local.wireguard-net-watcher"), sc_cb, &ctx);
    if (!sc_store) {
        rc = 2;
        goto cleanup;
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
        rc = 3;
        goto cleanup;
    }

    sc_src = SCDynamicStoreCreateRunLoopSource(NULL, sc_store, 0);
    if (!sc_src) {
        rc = 4;
        goto cleanup;
    }
    CFRunLoopAddSource(rl, sc_src, kCFRunLoopCommonModes);

    // 持锁发布 RunLoop 与 Source0；若停止信号已抢先到达，立即触发 Source0 并退出，彻底消除启停竞态
    pthread_mutex_lock(&g_mu);
    if (g_stop_requested) {
        pthread_mutex_unlock(&g_mu);
        goto cleanup;
    }
    g_runloop = (CFRunLoopRef)CFRetain(rl);
    g_stop_src = (CFRunLoopSourceRef)CFRetain(stop_src);
    pthread_mutex_unlock(&g_mu);

    CFRunLoopRun();

cleanup:
    pthread_mutex_lock(&g_mu);
    CFRunLoopRef old_rl = g_runloop;
    CFRunLoopSourceRef old_stop = g_stop_src;
    g_runloop = NULL;
    g_stop_src = NULL;
    pthread_mutex_unlock(&g_mu);
    if (old_stop) {
        CFRelease(old_stop);
    }
    if (old_rl) {
        CFRelease(old_rl);
    }

    if (sc_src) {
        CFRunLoopRemoveSource(rl, sc_src, kCFRunLoopCommonModes);
        CFRelease(sc_src);
    }
    if (sc_store) {
        CFRelease(sc_store);
    }
    if (pwr_src) {
        CFRunLoopRemoveSource(rl, pwr_src, kCFRunLoopCommonModes);
    }
    if (pwr_notifier != IO_OBJECT_NULL) {
        IODeregisterForSystemPower(&pwr_notifier);
    }
    if (g_pwr_root != IO_OBJECT_NULL) {
        IOServiceClose(g_pwr_root);
        g_pwr_root = IO_OBJECT_NULL;
    }
    if (pwr_port) {
        IONotificationPortDestroy(pwr_port);
    }
    if (stop_src) {
        CFRunLoopRemoveSource(rl, stop_src, kCFRunLoopCommonModes);
        CFRelease(stop_src);
    }
    return rc;
}

void wgn_stop_darwin_watcher(void) {
    pthread_mutex_lock(&g_mu);
    g_stop_requested = 1;
    CFRunLoopRef rl = g_runloop ? (CFRunLoopRef)CFRetain(g_runloop) : NULL;
    CFRunLoopSourceRef stop_src = g_stop_src ? (CFRunLoopSourceRef)CFRetain(g_stop_src) : NULL;
    pthread_mutex_unlock(&g_mu);

    if (stop_src) {
        CFRunLoopSourceSignal(stop_src);
        CFRelease(stop_src);
    }
    if (rl) {
        CFRunLoopStop(rl);
        CFRunLoopWakeUp(rl);
        CFRelease(rl);
    }
}
