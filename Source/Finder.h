// Locates the hooked bluetoothd functions: known builds from a fixed table (verified by the first 32 bytes of every
// function), otherwise by scanning bluetoothd's own code for anchor strings (same rules as tools/scan.py).

#import <Foundation/Foundation.h>

typedef NS_ENUM(NSUInteger, ACBFn) {
    ACBFnParseAdv,       // Apple 0x07 advertisement parser ("Decrypt AccessoryStatus ADV failed: no key")
    ACBFnSNForAddr,      // device serial for an address (called by the key lookup before getDeviceEncryptionKey SN:)
    ACBFnAACPDispatch,   // AACP battery record dispatcher (only caller of ACBFnAACPBattery)
    ACBFnAACPBattery,    // AACP battery record handler ("Create Battery for ...")
    ACBFnBattStatus,     // Settings battery reply (handleBTAccessoryGetDeviceBatteryStatusMsg), debug only
    ACBFnCount
};

typedef struct {
    void *fn[ACBFnCount];   // callable (PAC-signed) pointers; fn[ACBFnBattStatus] may be NULL
    uint32_t keyDictOffset; // offset of the key NSDictionary in the key manager object
    const char *source;     // name of the matched table entry, or "scan"
} ACBTargets;

// YES when every required function was found (all of them or none: on any doubt nothing should be hooked).
BOOL ACBFindTargets(ACBTargets *out);
