#import <os/lock.h>
#import "Debug.h"
#import "Hooks.h"

unsigned gCaseFlags;
uint32_t gFaked, gAccepted, gRejected;
uint32_t gCaseSubst, gCasePush;
// uint32_t gMgrSame, gMgrDiff;   // DISABLED with the ACBKeyLookup TEST

void ACBLog(NSString *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    static NSString *const dirs[] = { @"/var/mobile/tmp", @"/private/var/tmp", @"/tmp" };
    NSString *proc = [NSProcessInfo processInfo].processName ?: @"unknown";
    static NSDateFormatter *tsFormatter;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        tsFormatter = [NSDateFormatter new];
        tsFormatter.dateFormat = @"yyyy-MM-dd HH:mm:ss.SSS";
        tsFormatter.timeZone = [NSTimeZone timeZoneWithAbbreviation:@"UTC"];
    });
    NSString *ts;
    @synchronized (tsFormatter) { ts = [tsFormatter stringFromDate:[NSDate date]]; }
    NSData *line = [[NSString stringWithFormat:@"[%@] %@\n", ts, msg] dataUsingEncoding:NSUTF8StringEncoding];
    // Size limit: once the log passes kLogMaxBytes it is renamed to ACB-<process>.old.log (replacing the previous one)
    // and a new log starts, so at most ~2 x kLogMaxBytes stay on disk. If the rename is refused, the log is truncated.
    static const long kLogMaxBytes = 2 * 1024 * 1024;
    static os_unfair_lock lock = OS_UNFAIR_LOCK_INIT;
    os_unfair_lock_lock(&lock);
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
        NSString *path = [NSString stringWithFormat:@"%@/ACB-%@.log", dirs[i], proc];
        FILE *fp = fopen(path.fileSystemRepresentation, "a");
        if (!fp) continue;
        fseek(fp, 0, SEEK_END);
        if (ftell(fp) >= kLogMaxBytes) {
            fclose(fp);
            NSString *old = [NSString stringWithFormat:@"%@/ACB-%@.old.log", dirs[i], proc];
            BOOL moved = rename(path.fileSystemRepresentation, old.fileSystemRepresentation) == 0;
            fp = fopen(path.fileSystemRepresentation, moved ? "a" : "w");
            if (!fp) continue;
        }
        fwrite(line.bytes, 1, line.length, fp);
        fclose(fp);
        break;
    }
    os_unfair_lock_unlock(&lock);
}

NSString *ACBHex(const uint8_t *p, size_t n) {
    NSMutableString *s = [NSMutableString stringWithCapacity:n * 2];
    for (size_t i = 0; i < n; i++) [s appendFormat:@"%02x", p[i]];
    return s;
}

BOOL ACBShouldLog(NSString *key, NSString *val, double interval) {
    static NSMutableDictionary *vals, *times;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ vals = [NSMutableDictionary dictionary]; times = [NSMutableDictionary dictionary]; });
    CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();
    @synchronized (vals) {
        if (vals.count > 500) { [vals removeAllObjects]; [times removeAllObjects]; }
        if ([vals[key] isEqualToString:val] && now - [times[key] doubleValue] < interval) return NO;
        vals[key] = val;
        times[key] = @(now);
        return YES;
    }
}

// ---- Gaps between accepted case packets (how fast the case battery can update) ----

static CFAbsoluteTime gLastAccept;
static uint32_t gGapBucket[6];   // <0.5s, 0.5-1, 1-3, 3-10, 10-30, >=30
static double gGapMax;

void ACBMeasurePacket(const uint8_t *p) {
    CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();
    double gap = gLastAccept > 0 ? now - gLastAccept : -1;
    gLastAccept = now;
    if (gap >= 0) {
        int b = gap < 0.5 ? 0 : gap < 1 ? 1 : gap < 3 ? 2 : gap < 10 ? 3 : gap < 30 ? 4 : 5;
        gGapBucket[b]++;
        if (gap > gGapMax) gGapMax = gap;
    }
    ACBLog(@"pkt gap=%.2fs case=%u%%%@ lid=%@", gap, p[3] & 0x7f, (p[3] & 0x80) ? @" chg" : @"",
           (gCaseFlags & 1) ? @"closed" : @"open");
}

void ACBHeartbeatStart(void) {
    static dispatch_source_t timer;
    timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_global_queue(QOS_CLASS_UTILITY, 0));
    dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, 30 * NSEC_PER_SEC), 30 * NSEC_PER_SEC, 5 * NSEC_PER_SEC);
    dispatch_source_set_event_handler(timer, ^{
        static uint32_t pF, pA, pR, pS, pP;
        ACBLog(@"HB(30s) snFaked=%u accepted=%u rejected=%u aacpSubst=%u aacpPush=%u gaps <0.5:%u 0.5-1:%u 1-3:%u 3-10:%u 10-30:%u >=30:%u max=%.1fs lid=%@ caseID=%@",
               gFaked - pF, gAccepted - pA, gRejected - pR, gCaseSubst - pS, gCasePush - pP, gGapBucket[0], gGapBucket[1], gGapBucket[2], gGapBucket[3],
               gGapBucket[4], gGapBucket[5], gGapMax, (gCaseFlags & 1) ? @"closed" : @"open", ACBCurrentCaseID());
        pF = gFaked; pA = gAccepted; pR = gRejected; pS = gCaseSubst; pP = gCasePush;
        memset(gGapBucket, 0, sizeof(gGapBucket));
        gGapMax = 0;
    });
    dispatch_resume(timer);
}
