// Debug logging and measurements. Debug.m and Debug.x are only built with `make ACB_DEBUG=1`;
// in the release build ACBLog() compiles to nothing.

#import <Foundation/Foundation.h>

#ifdef ACB_DEBUG

// Appends a line to /var/mobile/tmp/ACB-<process>.log
// (on roothide read it at /rootfs/private/var/mobile/tmp/ACB-bluetoothd.log; on iOS 16 /private/var/tmp).
// At 1 MiB the next write rotates the log to ACB-<process>.old.log and starts a new one.
void ACBLog(NSString *fmt, ...) NS_FORMAT_FUNCTION(1, 2);
NSString *ACBHex(const uint8_t *p, size_t n);
// YES when the value for `key` changed, or `interval` seconds have passed since the last YES.
BOOL ACBShouldLog(NSString *key, NSString *val, double interval);

// Records the gap since the previous accepted case packet and logs the packet.
void ACBMeasurePacket(const uint8_t *plain);
// 30 s heartbeat with the counters below.
void ACBHeartbeatStart(void);
void ACBLogPowerSourceSet(uint64_t psid, NSDictionary *details);

extern unsigned gCaseFlags;                    // case accessoryStatusFlags (bit 0 = lid closed)
extern uint32_t gFaked, gAccepted, gRejected;  // serial substitutions, accepted / rejected case packets
extern uint32_t gCaseSubst, gCasePush;        // AACP "case unknown" records replaced / records fed (CaseBattery.x)
// extern uint32_t gMgrSame, gMgrDiff;        // DISABLED with the ACBKeyLookup TEST

#else

#define ACBLog(...)

#endif
