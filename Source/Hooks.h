// Entry points of the hook files. Logos requires %init(Group) in the file that defines the group,
// so each file exposes an init function and Tweak.x calls them from %ctor.

#import <Foundation/Foundation.h>

// CaseTrack.x
NSString *ACBCurrentCaseID(void);   // current UUID of the case's Find My near-owner advertisement, or nil
BOOL ACBMayDecodeCaseID(NSString *ident, uint64_t *generation);
BOOL ACBConfirmCaseID(NSString *ident, uint64_t generation);
void ACBInitCaseTrack(void);

// CaseKey.x: runtime pointers of the parser, serial-for-address and ccecb_one_shot, offset of the key dictionary
// in the key manager (0x218 on 17.1.1, 0x1f8 on 16.3.1).
void ACBInitCaseKey(void *parseAdv, void *snForAddr, void *ecbOneShot, uint32_t keyDictOffset);

// CaseBattery.x: AACP battery record dispatcher and handler (Settings' case value).
void ACBNoteCaseBattery(uint8_t raw);   // byte 3 of an accepted case AccessoryStatus (0x80 = charging)
void ACBInitCaseBattery(void *aacpDispatch, void *aacpBattery);

#ifdef ACB_DEBUG
// Debug.x (debug build only). iopsSet / iopsRelease may be NULL.
// batteryStatus = sub_1003c2158 (reply of kCBMsgIdAccessoryGetDeviceBatteryStatusMsg). Any may be NULL.
void ACBInitDebugHooks(void *iopsSet, void *iopsRelease, void *batteryStatus);
#endif
