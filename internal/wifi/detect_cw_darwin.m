#import <CoreWLAN/CoreWLAN.h>
#import <CoreLocation/CoreLocation.h>
#include <stdlib.h>

// CoreWLAN and CoreLocation glue for detect_cw_darwin.go.
//
// cgo compiles this file with manual reference counting (no -fobjc-arc),
// and the cgo threads that call into it have no autorelease pool of their
// own. Objective-C work that runs on the calling thread is therefore
// wrapped in @autoreleasepool; without one, every call leaves its
// autoreleased objects (a CoreWLAN XPC proxy per cwCurrentSSID call)
// alive for the life of the process. Work dispatched to the main queue or
// to wgPublishLocationStatus's queue runs inside a pool already.
//
// Location Services state lives in Go: wgPublishLocationStatus reports each
// state from the main-thread gLocManager to goLocationAuthChanged, and
// LocationAuthorization reads Go's copy. The helper never calls
// cwRequestLocationAuthorization, so it never reports a state.

// wgPublishLocationStatus reports raw to Go. It runs the work on a private
// serial queue so reports keep their order and +locationServicesEnabled
// (an XPC round trip that Apple warns against on the main thread) is only
// called off the main thread, inside an autorelease pool. That class method is only consulted for "denied",
// because a system-wide off switch is reported to the app as denied.
static void wgPublishLocationStatus(int raw) {
    static dispatch_queue_t queue;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        queue = dispatch_queue_create("wireguide.location-status", DISPATCH_QUEUE_SERIAL);
    });
    dispatch_async(queue, ^{
        @autoreleasepool {
            extern void goLocationAuthChanged(int);
            int status = raw;
            if (status == (int)kCLAuthorizationStatusDenied && ![CLLocationManager locationServicesEnabled]) {
                status = -2;
            }
            goLocationAuthChanged(status);
        }
    });
}

// WGLocationDelegate receives gLocManager's authorization changes on the
// main thread. CoreLocation documents this callback for changes to the
// app's own setting and to the system-wide Location Services switch.
@interface WGLocationDelegate : NSObject <CLLocationManagerDelegate>
@end
@implementation WGLocationDelegate
- (void)locationManagerDidChangeAuthorization:(CLLocationManager *)manager {
    wgPublishLocationStatus((int)manager.authorizationStatus);
}
@end

static CLLocationManager *gLocManager = nil;
static WGLocationDelegate *gLocDelegate = nil;

// cwRequestLocationAuthorization triggers the CoreLocation authorization flow
// so this .app bundle appears in System Settings → Location Services, and
// reports the new manager's current state to Go. The work is dispatched to
// the main thread; safe to call multiple times.
void cwRequestLocationAuthorization(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gLocManager != nil) return;
        gLocDelegate = [[WGLocationDelegate alloc] init];
        gLocManager = [[CLLocationManager alloc] init];
        gLocManager.delegate = gLocDelegate;
        wgPublishLocationStatus((int)gLocManager.authorizationStatus);
        [gLocManager requestWhenInUseAuthorization];
    });
}

// cwCurrentSSID and cwInterfaceName return a strdup'd copy (the caller
// frees it) or NULL. The copy is made inside the pool, before the
// autoreleased NSString it comes from is released.
const char* cwCurrentSSID(void) {
    @autoreleasepool {
        CWInterface *iface = [[CWWiFiClient sharedWiFiClient] interface];
        NSString *ssid = iface ? [iface ssid] : nil;
        if (!ssid || ssid.length == 0) return NULL;
        return strdup([ssid UTF8String]);
    }
}

const char* cwInterfaceName(void) {
    @autoreleasepool {
        CWInterface *iface = [[CWWiFiClient sharedWiFiClient] interface];
        NSString *name = iface ? [iface interfaceName] : nil;
        if (!name || name.length == 0) return NULL;
        return strdup([name UTF8String]);
    }
}

// ---------- Event-driven SSID monitor ----------
//
// CoreWLAN exposes change notifications via the CWEventDelegate protocol.
// Subscribing to CWEventTypeSSIDDidChange / linkDidChange replaces the
// 5-second polling loop we previously used — the OS calls us only when
// the user actually moves between networks.
//
// Threading: Obj-C delegate callbacks fire on the main thread by default.
// We invoke the C function pointer that Go provided; Go does a non-blocking
// channel send. No locks, no allocations beyond the strdup'd c-string.

@interface WGSSIDDelegate : NSObject <CWEventDelegate>
@end

@implementation WGSSIDDelegate
- (void)ssidDidChangeForWiFiInterfaceWithName:(NSString *)interfaceName {
    extern void goSSIDChanged(const char *);
    CWWiFiClient *client = [CWWiFiClient sharedWiFiClient];
    CWInterface *iface = [client interfaceWithName:interfaceName];
    NSString *ssid = iface ? [iface ssid] : nil;
    const char *cstr = (ssid && ssid.length > 0) ? strdup([ssid UTF8String]) : strdup("");
    goSSIDChanged(cstr);
    // goSSIDChanged is responsible for free()ing — it copies into Go memory.
}

// linkDidChange also fires when the user joins/leaves networks. Treat it as
// an SSID-change signal so we don't miss transitions ssidDidChange skipped.
- (void)linkDidChangeForWiFiInterfaceWithName:(NSString *)interfaceName {
    [self ssidDidChangeForWiFiInterfaceWithName:interfaceName];
}
@end

static WGSSIDDelegate *gSSIDDelegate = nil;
static BOOL gSSIDMonitorActive = NO;

// cwStartSSIDMonitor subscribes the singleton delegate to CWWiFiClient
// SSID + link events. Returns 0 on success, non-zero (errno-like) on
// failure — caller (Go) falls back to polling if non-zero.
//
// Defensive against being called from a process without a running
// main-thread runloop (e.g., the helper daemon — which now polls
// instead, but a stray call must NEVER hang the process). We use
// dispatch_async + a 2 s timeout-bounded semaphore so the worst case
// is "return an error" rather than "SIGTRAP / hang forever".
int cwStartSSIDMonitor(void) {
    // If we're on the main thread already, dispatch_sync(main, ...) would
    // deadlock — just run the body inline.
    if ([NSThread isMainThread]) {
        if (gSSIDMonitorActive) return 0;
        CWWiFiClient *client = [CWWiFiClient sharedWiFiClient];
        if (!client) return 1;
        if (!gSSIDDelegate) gSSIDDelegate = [[WGSSIDDelegate alloc] init];
        [client setDelegate:gSSIDDelegate];
        NSError *err = nil;
        [client startMonitoringEventWithType:CWEventTypeSSIDDidChange error:&err];
        if (err) return 2;
        [client startMonitoringEventWithType:CWEventTypeLinkDidChange error:&err];
        if (err) return 3;
        gSSIDMonitorActive = YES;
        return 0;
    }

    __block int result = 0;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    dispatch_async(dispatch_get_main_queue(), ^{
        do {
            if (gSSIDMonitorActive) break;
            CWWiFiClient *client = [CWWiFiClient sharedWiFiClient];
            if (!client) { result = 1; break; }
            if (!gSSIDDelegate) gSSIDDelegate = [[WGSSIDDelegate alloc] init];
            [client setDelegate:gSSIDDelegate];
            NSError *err = nil;
            [client startMonitoringEventWithType:CWEventTypeSSIDDidChange error:&err];
            if (err) { result = 2; break; }
            [client startMonitoringEventWithType:CWEventTypeLinkDidChange error:&err];
            if (err) { result = 3; break; }
            gSSIDMonitorActive = YES;
        } while (0);
        dispatch_semaphore_signal(sem);
    });

    // 2 s timeout. If the main-queue runloop is not actually running
    // (headless daemon, etc.) the block above will never execute and the
    // semaphore will never signal — bail out with an error so the Go
    // caller falls back to polling instead of hanging forever.
    if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 2LL * NSEC_PER_SEC)) != 0) {
        return 99; // timeout — no main-queue runloop
    }
    return result;
}

// cwStopSSIDMonitor tears down the subscription. Idempotent — safe to
// call when not active. Same defensive dispatch pattern as start.
void cwStopSSIDMonitor(void) {
    if ([NSThread isMainThread]) {
        if (!gSSIDMonitorActive) return;
        CWWiFiClient *client = [CWWiFiClient sharedWiFiClient];
        NSError *err = nil;
        [client stopMonitoringEventWithType:CWEventTypeSSIDDidChange error:&err];
        [client stopMonitoringEventWithType:CWEventTypeLinkDidChange error:&err];
        [client setDelegate:nil];
        gSSIDMonitorActive = NO;
        return;
    }
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gSSIDMonitorActive) {
            CWWiFiClient *client = [CWWiFiClient sharedWiFiClient];
            NSError *err = nil;
            [client stopMonitoringEventWithType:CWEventTypeSSIDDidChange error:&err];
            [client stopMonitoringEventWithType:CWEventTypeLinkDidChange error:&err];
            [client setDelegate:nil];
            gSSIDMonitorActive = NO;
        }
        dispatch_semaphore_signal(sem);
    });
    // 1 s budget — best-effort. If the main queue isn't running, we
    // can't actually tear down anyway; return so the caller can
    // continue shutdown.
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 1LL * NSEC_PER_SEC));
}
