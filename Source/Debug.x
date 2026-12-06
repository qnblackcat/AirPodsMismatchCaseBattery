// Debug build only: accessory scanning and IOPS power source lifecycle.
// Apple creates a new case power source whenever the case UUID changes and removes them all when the screen turns off.

#import "Private.h"
#import "Hooks.h"
#import "Debug.h"

static NSMutableDictionary *ACBPSInfo(void) {
    static NSMutableDictionary *d;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ d = [NSMutableDictionary dictionary]; });
    return d;
}

%group DebugScan

// Apple only scans for accessories while the screen is on: log it to explain gaps in the measurements.
%hook CBAccessoryDaemon

- (void)_screenOnChanged {
    %orig;
    ACBLog(@"_screenOnChanged");
}

- (void)_accessoryDiscoveryEnsureStarted {
    static CFAbsoluteTime last;
    CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();
    if (now - last > 30) ACBLog(@"_accessoryDiscoveryEnsureStarted");
    last = now;
    %orig;
}

- (void)_accessoryDiscoveryEnsureStopped {
    ACBLog(@"_accessoryDiscoveryEnsureStopped");
    %orig;
}

%end

%end

%group DebugIOPS

%hookf(int, IOPSSetPowerSourceDetails, uint64_t psid, CFDictionaryRef details) {
    NSDictionary *d = (__bridge NSDictionary *)details;
    NSString *desc = [NSString stringWithFormat:@"part=%@ name=%@ transport=%@ acc=%@ cap=%@ chg=%@", d[@"Part Identifier"], d[@"Name"],
                      d[@"Transport Type"], d[@"Accessory Identifier"], d[@"Current Capacity"], d[@"Is Charging"]];
    BOOL fresh;
    @synchronized (ACBPSInfo()) {
        fresh = ![ACBPSInfo()[@(psid)] isEqualToString:desc];
        ACBPSInfo()[@(psid)] = desc;
    }
    if (fresh) ACBLog(@"IOPS set id=%llx %@", psid, desc);
    return %orig;
}

%hookf(int, IOPSReleasePowerSource, uint64_t psid) {
    NSString *info;
    @synchronized (ACBPSInfo()) { info = ACBPSInfo()[@(psid)]; [ACBPSInfo() removeObjectForKey:@(psid)]; }
    ACBLog(@"IOPS release id=%llx %@", psid, info ?: @"(unknown)");
    return %orig;
}

%end

// What Settings receives: sub_1003c2158(mgrID, device, out) fills 5 x {uint8 level; uint32 isCharging}
// in the order Single, Right, Left, Case, Combined (see the reply keys in sub_1005457a0).
typedef struct { uint8_t level; uint32_t charging; } ACBBattEntry;

%group DebugBattStatus

%hookf(int, ACBBatteryStatus, void *mgr, void *device, ACBBattEntry *out) {
    int r = %orig;
    if (!out) return r;
    NSString *v = [NSString stringWithFormat:@"ret=%d single=%u/%u right=%u/%u left=%u/%u case=%u/%u combined=%u/%u", r,
                   out[0].level, out[0].charging, out[1].level, out[1].charging, out[2].level, out[2].charging,
                   out[3].level, out[3].charging, out[4].level, out[4].charging];
    if (ACBShouldLog(@"battstatus", v, 60)) ACBLog(@"GetDeviceBatteryStatus (Settings) %@", v);
    return r;
}

%end

void ACBInitDebugHooks(void *iopsSet, void *iopsRelease, void *batteryStatus) {
    if (iopsSet && iopsRelease) %init(DebugIOPS, IOPSSetPowerSourceDetails = iopsSet, IOPSReleasePowerSource = iopsRelease);
    if (batteryStatus) %init(DebugBattStatus, ACBBatteryStatus = batteryStatus);
    %init(DebugScan);
}
