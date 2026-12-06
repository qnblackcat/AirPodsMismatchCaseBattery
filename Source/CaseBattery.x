// Case battery for Settings (Bluetooth > AirPods page). Addresses below: bluetoothd iOS 17.1.1.
//
// Settings reads the battery through kCBMsgIdAccessoryGetDeviceBatteryStatusMsg, which returns the levels stored on the
// buds' classic/AACP device (RESEARCH.md section 15). Those levels are written by the AACP battery handler
// sub_1002289d4(entry, rec, publish), rec = packed bytes [type, 0x01, level, status, 0x01] (type 8 = case;
// status 1 = charging, 2 = not charging, 3/4 = case not connected).
// Its only caller is sub_100228604(mgr, addr, count, recs): mgr = global singleton, addr = 6-byte buds address; it looks the
// device up by address under the mgr+0x168 mutex and calls the handler for each 5-byte record.
//
// 1. With a bud out of the case the buds send the case as level 0xff/0 with status 4, so Settings hides the case.
//    That record is replaced with the last case value decrypted from the case's own advertisement (CaseKey.x).
// 2. The buds send no more case records while they stay out, so whenever the advertised value changes (and then stays the
//    same for 2 s) the tweak feeds a new case record through sub_100228604 on the queue it last ran on (the device is looked up again by address,
//    so no internal pointer is kept).
// For Apple accessories the handler never publishes type 8 to IOPS, so the widget does not get a duplicate.

#import <os/lock.h>
#import <pthread.h>
#import "Hooks.h"
#import "Debug.h"

typedef void (*ACBDispatchFn)(void *mgr, const uint8_t *addr, unsigned count, const uint8_t *recs);

static os_unfair_lock gBattLock = OS_UNFAIR_LOCK_INIT;
static uint8_t gCaseRaw = 0xff;        // byte 3 of the decrypted case AccessoryStatus, 0xff = none yet
static CFAbsoluteTime gCaseRawTime;
static BOOL gCaseOut;                  // the buds' last real case record was "not connected" (a bud is out)
static uint8_t gShownRaw = 0xff;       // case value last handed to the handler (same encoding as gCaseRaw)
static void *gMgr;                     // sub_100228604 context of the last real case record
static uint8_t gAddr[6];
static dispatch_queue_t gQueue;
static ACBDispatchFn gDispatch;        // sub_100228604 (calls go through the hook below)

static __thread BOOL tSynth;           // inside a call made by the tweak
static __thread uint8_t tRec[8];       // replacement record, outlives the handler call on this thread

static BOOL ACBLastCaseBattery(uint8_t *raw, double *age) {
    os_unfair_lock_lock(&gBattLock);
    uint8_t v = gCaseRaw;
    CFAbsoluteTime t = gCaseRawTime;
    os_unfair_lock_unlock(&gBattLock);
    if (v == 0xff) return NO;
    *raw = v;
    *age = CFAbsoluteTimeGetCurrent() - t;
    return YES;
}

static void ACBFillRec(uint8_t *rec, uint8_t raw) {
    rec[0] = 8;
    rec[1] = 1;
    rec[2] = raw & 0x7f;
    rec[3] = (raw & 0x80) ? 1 : 2;
    rec[4] = 1;
}

// The advertised value can flap for a moment (charging bit toggled 3 times in 1.4 s when the cable was plugged in), so a
// record is fed only once the value has stayed the same for this long.
static const double kPushDelay = 2.0;
static uint32_t gPushGen;              // bumped on every change; a scheduled push only runs if it is still the latest
static BOOL gPushPending;

// Runs on the AACP queue kPushDelay after the last change.
static void ACBPushIfStable(uint32_t gen) {
    void *mgr = NULL;
    struct { uint8_t b[6]; } addr;
    uint8_t raw = 0xff;
    os_unfair_lock_lock(&gBattLock);
    if (gen == gPushGen) {
        gPushPending = NO;
        if (gCaseOut && gMgr && gCaseRaw != 0xff && gCaseRaw != gShownRaw) {
            raw = gShownRaw = gCaseRaw;
            mgr = gMgr;
            memcpy(addr.b, gAddr, 6);
        }
    }
    os_unfair_lock_unlock(&gBattLock);
    if (!mgr) return;
    uint8_t rec[5];
    ACBFillRec(rec, raw);
#ifdef ACB_DEBUG
    gCasePush++;
    ACBLog(@"push case rec %@ (buds out)", ACBHex(rec, 5));
#endif
    tSynth = YES;
    gDispatch(mgr, addr.b, 1, rec);
    tSynth = NO;
}

// Called by CaseKey.x for every accepted case packet (advertisement parser thread).
void ACBNoteCaseBattery(uint8_t raw) {
    if (raw == 0xff || (raw & 0x7f) > 100) return;
    dispatch_queue_t queue = nil;
    uint32_t gen = 0;
    os_unfair_lock_lock(&gBattLock);
    uint8_t prev = gCaseRaw;
    gCaseRaw = raw;
    gCaseRawTime = CFAbsoluteTimeGetCurrent();
    if (gCaseOut && gMgr && gQueue && gDispatch && raw != gShownRaw && (raw != prev || !gPushPending)) {
        gen = ++gPushGen;
        gPushPending = YES;
        queue = gQueue;
    }
    os_unfair_lock_unlock(&gBattLock);
    if (!queue) return;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(kPushDelay * NSEC_PER_SEC)), queue, ^{ ACBPushIfStable(gen); });
}

%group CaseBattery

%hookf(void, ACBAACPDispatch, void *mgr, const uint8_t *addr, unsigned count, const uint8_t *recs) {
    if (!tSynth && mgr && addr && recs) {
        for (unsigned i = 0; i < (count & 0xff); i++) {
            if (recs[i * 5] != 8) continue;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
            dispatch_queue_t q = dispatch_get_current_queue();
#pragma clang diagnostic pop
            // A global (concurrent) queue would let the pushed record run next to bluetoothd's own work: no pushes then.
            const char *qLabel = dispatch_queue_get_label(DISPATCH_CURRENT_QUEUE_LABEL);
            if (!qLabel || strncmp(qLabel, "com.apple.root.", 15) == 0) q = nil;
            os_unfair_lock_lock(&gBattLock);
            gMgr = mgr;
            memcpy(gAddr, addr, 6);
            gQueue = q;
            os_unfair_lock_unlock(&gBattLock);
#ifdef ACB_DEBUG
            if (ACBShouldLog(@"aacpq", @(qLabel ?: "?"), 3600))
                ACBLog(@"AACP dispatch queue '%s'%@ thread %p mgr=%p addr=%@", qLabel ?: "?", q ? @"" : @" (NOT usable, no pushes)",
                       (void *)pthread_self(), mgr, ACBHex(addr, 6));
#endif
            break;
        }
    }
    %orig;
}

%hookf(void *, ACBAACPBattery, void *entry, const uint8_t *rec, int publish) {
    if (!rec || rec[0] != 8 || tSynth) return %orig;
    uint8_t level = rec[2], status = rec[3];
    BOOL unknown = status == 3 || status == 4 || level > 100;
    uint8_t raw;
    double age = 0;
    BOOL have = unknown && ACBLastCaseBattery(&raw, &age);
    os_unfair_lock_lock(&gBattLock);
    gCaseOut = unknown;
    gShownRaw = unknown ? (have ? raw : 0xff) : (uint8_t)(level | (status == 1 ? 0x80 : 0));
    os_unfair_lock_unlock(&gBattLock);
    if (!have) {
#ifdef ACB_DEBUG
        ACBLog(@"AACP case rec %@ publish=%d -> %@", ACBHex(rec, 5), publish, unknown ? @"unknown, no ADV value yet" : @"kept");
#endif
        return %orig;
    }
    memcpy(tRec, rec, 5);
    ACBFillRec(tRec, raw);
#ifdef ACB_DEBUG
    gCaseSubst++;
    ACBLog(@"AACP case rec %@ publish=%d -> substituted %@ (ADV value %.0fs old)", ACBHex(rec, 5), publish, ACBHex(tRec, 5), age);
#endif
    return %orig(entry, tRec, publish);
}

%end

void ACBInitCaseBattery(void *aacpDispatch, void *aacpBattery) {
    gDispatch = (ACBDispatchFn)aacpDispatch;
    %init(CaseBattery, ACBAACPDispatch = aacpDispatch, ACBAACPBattery = aacpBattery);
}
