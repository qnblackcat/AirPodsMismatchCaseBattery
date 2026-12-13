// Case tracking: current UUID of the case's Find My near-owner advertisement.
// The case rotates its private address (and so the CBDevice UUID) every ~15-20 minutes.

#import <os/lock.h>
#import <CommonCrypto/CommonDigest.h>
#import "Private.h"
#import "Hooks.h"
#import "Debug.h"

static os_unfair_lock gCaseLock = OS_UNFAIR_LOCK_INIT;
static NSString *gCaseID;
static NSString *gPreviousCaseID;
static NSString *gPublishedID;
static NSString *gPreviousPublishedID;
static NSString *gCandidateID;
static uint64_t gCaseGeneration;

@interface CBAccessoryInfo (ACBCaseSource)
- (struct OpaqueIOPSPowerSourceID *)powerSourceIDCase;
- (NSDictionary *)powerSourceDetailsCase;
@end

static BOOL ACBCaseIDMatches(NSString *a, NSString *b) {
    return a && b && [a caseInsensitiveCompare:b] == NSOrderedSame;
}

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
    knownCase = ACBCaseIDMatches(gCaseID, ident);
    os_unfair_lock_unlock(&gCaseLock);
    if (firstForSrc) ACBLog(@"TEST case uuid %@ seen via %s (%@)", ident, srcName[src], knownCase ? @"already current" : @"not current");
#endif
    os_unfair_lock_lock(&gCaseLock);
    if (!ACBCaseIDMatches(ident, gCaseID) && !ACBCaseIDMatches(ident, gPreviousCaseID) &&
        !ACBCaseIDMatches(ident, gCandidateID)) gCandidateID = [ident copy];
    os_unfair_lock_unlock(&gCaseLock);
}

// Snapshot the rotation at lookup. Another discovery during decryption may replace the
// candidate, but only a confirmed rotation makes an in-flight result obsolete.
BOOL ACBMayDecodeCaseID(NSString *ident, uint64_t *generation) {
    os_unfair_lock_lock(&gCaseLock);
    BOOL eligible = ACBCaseIDMatches(ident, gCaseID) || ACBCaseIDMatches(ident, gCandidateID);
    *generation = gCaseGeneration;
    os_unfair_lock_unlock(&gCaseLock);
    return eligible;
}

// A namespaced UUIDv8 from the first 128 bits of SHA-256. Keep the input format
// stable: accessory widgets persist this UUID when the user selects the case.
static NSString *ACBPublishedIDForSerial(NSString *serial) {
    NSString *name = [@"com.qn.airpodsmismatchcasebattery/case/" stringByAppendingString:serial];
    NSData *bytes = [name dataUsingEncoding:NSUTF8StringEncoding];
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(bytes.bytes, (CC_LONG)bytes.length, digest);
    digest[6] = (digest[6] & 0x0f) | 0x80;
    digest[8] = (digest[8] & 0x3f) | 0x80;
    return [[NSUUID alloc] initWithUUIDBytes:digest].UUIDString;
}

BOOL ACBConfirmCaseID(NSString *ident, uint64_t generation, NSString *serial) {
    os_unfair_lock_lock(&gCaseLock);
    BOOL current = ACBCaseIDMatches(ident, gCaseID);
    BOOL changed = !current && generation == gCaseGeneration && !ACBCaseIDMatches(ident, gPreviousCaseID);
    if (changed) {
        gPreviousCaseID = gCaseID;
        gPreviousPublishedID = gPublishedID;
        gCaseID = [ident copy];
        gPublishedID = ACBPublishedIDForSerial(serial);
        if (ACBCaseIDMatches(ident, gCandidateID)) gCandidateID = nil;
        gCaseGeneration++;
    }
    os_unfair_lock_unlock(&gCaseLock);
    if (changed) ACBLog(@"confirmed case id -> %@", ident);
    return current || changed;
}

// Runs after discovery on the daemon queue. Keep the previous UUID even after a successful
// removal so a new power source for that UUID can be removed on the next wake.
static void ACBRemoveStaleCaseInfo(CBAccessoryDaemon *daemon, NSString *callbackID) {
    os_unfair_lock_lock(&gCaseLock);
    NSString *current = gCaseID;
    NSString *previous = gPreviousCaseID;
    os_unfair_lock_unlock(&gCaseLock);
    if (!previous || !(ACBCaseIDMatches(callbackID, current) || ACBCaseIDMatches(callbackID, previous))) return;

    NSMutableDictionary *map = nil;
    @try { map = [daemon valueForKey:@"accessoryInfoMap"]; } @catch (NSException *e) { return; }
    if (![map isKindOfClass:[NSMutableDictionary class]]) return;
    CBAccessoryInfo *replacement = nil;
    id staleKey = nil;
    for (id key in map) {
        NSString *ident = [key description];
        if (ACBCaseIDMatches(ident, current)) replacement = map[key];
        else if (ACBCaseIDMatches(ident, previous)) staleKey = key;
    }
    if (!staleKey || ![replacement respondsToSelector:@selector(powerSourceIDCase)] ||
        ![replacement respondsToSelector:@selector(powerSourceDetailsCase)] || ![replacement powerSourceIDCase]) return;
    NSDictionary *details = [replacement powerSourceDetailsCase];
    if (![details[@"Part Identifier"] isEqual:@"Case"] ||
        !ACBCaseIDMatches([details[@"Accessory Identifier"] description], current) || !details[@"Current Capacity"]) return;

    CBAccessoryInfo *stale = map[staleKey];
    if (![stale isKindOfClass:%c(CBAccessoryInfo)] || stale == replacement) return;
    ACBLog(@"remove stale case info %@ (published %@, callback %@)", staleKey, current, callbackID);
    [stale powerSourceRemove];
    [map removeObjectForKey:staleKey];
}

%group CaseTrack

%hook CBAccessoryDaemon

- (void)_accessoryDiscoveryFoundDevice:(CBDevice *)dev {
    %orig;
    ACBRemoveStaleCaseInfo(self, dev.identifier);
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

%group CaseIOPS

%hookf(int, IOPSSetPowerSourceDetails, uint64_t psid, CFDictionaryRef details) {
    NSDictionary *published = (__bridge NSDictionary *)details;
    if ([published[@"Part Identifier"] isEqual:@"Case"]) {
        NSString *ident = [published[@"Accessory Identifier"] description];
        os_unfair_lock_lock(&gCaseLock);
        NSString *stableID = nil;
        if (ACBCaseIDMatches(ident, gCaseID)) stableID = gPublishedID;
        else if (ACBCaseIDMatches(ident, gPreviousCaseID)) stableID = gPreviousPublishedID;
        os_unfair_lock_unlock(&gCaseLock);

        if (stableID) {
            // CBAccessoryInfo retains the original details for updates and stale-source cleanup.
            NSMutableDictionary *copy = [published mutableCopy];
            copy[@"Accessory Identifier"] = stableID;
            published = copy;
        }
    }
#ifdef ACB_DEBUG
    ACBLogPowerSourceSet(psid, published);
#endif
    return %orig(psid, (__bridge CFDictionaryRef)published);
}

%end

void ACBInitCaseTrack(void *iopsSet) {
    %init(CaseTrack);
    if (iopsSet) %init(CaseIOPS, IOPSSetPowerSourceDetails = iopsSet);
}
