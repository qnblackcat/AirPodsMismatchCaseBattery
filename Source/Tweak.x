// AirPodsMismatchCaseBattery: show the AirPods Pro 2 case battery (even with the lid closed) for a "mismatched" set.
//
// How it works (RESEARCH.md section 13): the case broadcasts an AES-encrypted BLE "AccessoryStatus" advertisement
// (Apple 0x07, subtype 0x06). bluetoothd decrypts it with the Magic Pairing key, looked up by address and, failing that,
// by the device's serial number. The case uses a rotating private address, and for a mismatched set bluetoothd cannot
// map that address to the case serial -> "no key" -> no case battery.
// The tweak only supplies that mapping: when bluetoothd asks for the serial of the case device and gets nil, return
// the case serial taken from the key dictionary. Decryption, CBAccessoryInfo and the "AirPods Case" IOPS power
// source are Apple's own code.
//
// Files:
//   Tweak.x       %ctor: finds the bluetoothd functions, resolves symbols, initializes the hook groups
//   Finder.h/.m   bluetoothd functions: fixed table of known builds, otherwise a scan for anchor strings
//   CaseTrack.x   tracks the case UUID, removes duplicate "AirPods Case" entries
//   CaseKey.x     returns the case serial for the case address, validates the decrypted packet
//   CaseBattery.x Settings page: replaces the buds' "case unknown" AACP record with the advertised case value and
//                 feeds new values while the buds are out of the case
//   Debug.x       debug build only: scanning, IOPS and Settings battery logs
//   Debug.h/.m    debug logging and measurements
//
// Known bluetoothd builds (iOS 17.1.1, 16.3.1) are matched by address + first 32 bytes of each function; other builds are
// scanned (Finder.m, tools/scan.py). If anything is missing or ambiguous the tweak hooks nothing.

#import <substrate.h>   // Logos only adds it to files with hooks; this file has only %ctor
#import "Hooks.h"
#import "Finder.h"
#import "Debug.h"

static void *ACBFindSymbol(const char *image, const char *sym) {
    MSImageRef img = MSGetImageByName(image);
    return img ? MSFindSymbol(img, sym) : NULL;
}

%ctor {
    if (![[NSProcessInfo processInfo].processName isEqualToString:@"bluetoothd"]) return;
    ACBLog(@"loaded in bluetoothd pid=%d", getpid());

    ACBTargets t;
    void *ecb = ACBFindSymbol("/usr/lib/system/libcorecrypto.dylib", "_ccecb_one_shot");
    if (!ACBFindTargets(&t) || !ecb) {
        ACBLog(@"bluetoothd functions not found (ccecb_one_shot=%p), tweak disabled", ecb);
        return;
    }
    ACBInitCaseTrack();
    ACBInitCaseKey(t.fn[ACBFnParseAdv], t.fn[ACBFnSNForAddr], ecb, t.keyDictOffset);
    ACBInitCaseBattery(t.fn[ACBFnAACPDispatch], t.fn[ACBFnAACPBattery]);   // Settings page

#ifdef ACB_DEBUG
    const char *iokit = "/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit";
    ACBInitDebugHooks(ACBFindSymbol(iokit, "_IOPSSetPowerSourceDetails"), ACBFindSymbol(iokit, "_IOPSReleasePowerSource"),
                      t.fn[ACBFnBattStatus]);
    ACBHeartbeatStart();
#endif
}
