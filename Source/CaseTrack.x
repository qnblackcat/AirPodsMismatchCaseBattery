// Case tracking: current UUID of the case's Find My near-owner advertisement.
// The case rotates its private address (and so the CBDevice UUID) every ~15-20 minutes.

#import <os/lock.h>
#import "Private.h"
#import "Hooks.h"
#import "Debug.h"

static os_unfair_lock gCaseLock = OS_UNFAIR_LOCK_INIT;
static NSString *gCaseID;
static NSMutableSet *gOldCaseIDs;   // previous case UUIDs, whose power sources must be removed

NSString *ACBCurrentCaseID(void) {
    os_unfair_lock_lock(&gCaseLock);
    NSString *v = gCaseID;
    os_unfair_lock_unlock(&gCaseLock);
    return v;
}

static void ACBNoteDevice(CBDevice *d, int src) {
    if (!(d.discoveryFlags & 0x20000000000ULL)) return;   // ObjectDiscoveryNearOwner
    if (d.objectDiscoveryProductID != 0xfffd) return;      // AirPods case (0xfffe is another Find My device)
    NSString *ident = d.identifier;
    if (!ident) return;
#ifdef ACB_DEBUG
    gCaseFlags = d.accessoryStatusFlags;
    // TEST: does each CBDevice hook see every case UUID on its own? If one always does, the other hook can go.
    static NSString *seen[2];
    static const char *const srcName[2] = { "updateWithCBDevice", "setAccessoryStatusFlags" };
    BOOL firstForSrc = NO, knownCase = NO;
    os_unfair_lock_lock(&gCaseLock);
    if (![seen[src] isEqualToString:ident]) { seen[src] = [ident copy]; firstForSrc = YES; }
    knownCase = [gCaseID isEqualToString:ident];
    os_unfair_lock_unlock(&gCaseLock);
    if (firstForSrc) ACBLog(@"TEST case uuid %@ seen via %s (%@)", ident, srcName[src], knownCase ? @"already current" : @"NEW");
#endif
    BOOL changed = NO;
    os_unfair_lock_lock(&gCaseLock);
    if (![gCaseID isEqualToString:ident]) {
        if (gCaseID) {
            if (!gOldCaseIDs) gOldCaseIDs = [NSMutableSet set];
            if (gOldCaseIDs.count > 50) [gOldCaseIDs removeAllObjects];
            [gOldCaseIDs addObject:gCaseID];
        }
        [gOldCaseIDs removeObject:ident];
        gCaseID = [ident copy];
        changed = YES;
    }
    os_unfair_lock_unlock(&gCaseLock);
    if (changed) ACBLog(@"case id -> %@", ident);
}

// Apple treats every case address as a new accessory and only removes the old power source when the screen turns off,
// which leaves two "AirPods Case" entries in the widget. Once the case shows up under its current UUID, remove the
// entries of its previous UUIDs. Runs on CBAccessoryDaemon's dispatch queue.
static void ACBRemoveStaleCaseInfos(CBAccessoryDaemon *daemon, NSString *current) {
    NSMutableDictionary *map = nil;
    @try { map = [daemon valueForKey:@"accessoryInfoMap"]; } @catch (NSException *e) { return; }
    if (![map isKindOfClass:[NSMutableDictionary class]]) return;
    for (id key in [map allKeys]) {
        NSString *k = [key description];
        if ([k caseInsensitiveCompare:current] == NSOrderedSame) continue;
        os_unfair_lock_lock(&gCaseLock);
        BOOL old = [gOldCaseIDs containsObject:k];
        if (old) [gOldCaseIDs removeObject:k];
        os_unfair_lock_unlock(&gCaseLock);
        if (!old) continue;
        CBAccessoryInfo *info = map[key];
        ACBLog(@"remove stale case info %@ (current %@)", k, current);
        if ([info isKindOfClass:%c(CBAccessoryInfo)]) [info powerSourceRemove];
        [map removeObjectForKey:key];
    }
}

%group CaseTrack

%hook CBAccessoryDaemon

- (void)_accessoryDiscoveryFoundDevice:(CBDevice *)dev {
    %orig;
    NSString *cur = ACBCurrentCaseID();
    NSString *ident = dev.identifier;   // [nil caseInsensitiveCompare:] returns NSOrderedSame, so check for nil first
    if (cur && ident && [ident caseInsensitiveCompare:cur] == NSOrderedSame) ACBRemoveStaleCaseInfos(self, cur);
}

%end

%hook CBDevice

- (unsigned long long)updateWithCBDevice:(id)other {
    unsigned long long r = %orig;
    ACBNoteDevice(self, 0);
    return r;
}

- (void)setAccessoryStatusFlags:(unsigned int)flags {
    %orig;
    ACBNoteDevice(self, 1);
}

%end

%end

void ACBInitCaseTrack(void) {
    %init(CaseTrack);
}
