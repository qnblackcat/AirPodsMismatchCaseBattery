// Map the case's rotating address to the case serial (addresses below: bluetoothd iOS 17.1.1).
// sub_100645b6c(mgr, addr, rec)       Apple 0x07 advertisement parser (0x06 AccessoryStatus / 0x08 FindMyAccessory)
// sub_1006579c8(mgr, addr, outKey16)  key lookup: by address, else serial from sub_100625508, then by serial
// sub_100625508(obj, addrObj) -> SN   device serial for an address (nil for the case of a mismatched set)
// Key dictionary: NSDictionary at mgr+gKeyDictOff (0x218 on 17.1.1, 0x1f8 on 16.3.1; from Finder.m)
// (key = "Public <BDA>" or serial, value = 16-byte NSData).

#import "Hooks.h"
#import "Debug.h"

static uint32_t gKeyDictOff;
// Each invocation owns its lookup result, including when the parser is re-entered.
typedef struct {
    void *manager;
    NSString *__strong ident;
    NSString *__strong serial;
    NSData *__strong key;
    uint64_t generation;
} ACBPacket;
static __thread ACBPacket *tPacket;

// Case serial in the key dictionary: a 10-character key without spaces (earbud serials are 12 characters,
// addresses look like "Public ..."). With several candidates (several paired AirPods) do not guess: return nil.
static NSString *ACBCaseSN(void *mgr, NSData **key) {
    void *raw = *(void **)((char *)mgr + gKeyDictOff);
    id dict = (__bridge id)raw;
    if (![dict isKindOfClass:[NSDictionary class]]) return nil;
    NSString *found = nil;
    NSUInteger count = 0;
    for (id k in dict) {
        if (![k isKindOfClass:[NSString class]]) continue;
        NSString *s = k;
        if (s.length != 10 || [s rangeOfString:@" "].location != NSNotFound) continue;
        if (![dict[k] isKindOfClass:[NSData class]] || [(NSData *)dict[k] length] != 16) continue;
        found = s;
        count++;
    }
#ifdef ACB_DEBUG
    if (count != 1 && ACBShouldLog(@"casesn", [NSString stringWithFormat:@"%lu", (unsigned long)count], 300))
        ACBLog(@"case SN candidates = %lu, not substituting. keys: %@", (unsigned long)count, [(NSDictionary *)dict allKeys]);
#endif
    if (count != 1) return nil;
    *key = dict[found];
    return found;
}

// Observed AccessoryStatus plaintext: 15 20 0X <case> <L> <R> ... (battery 0-100, bit 0x80 = charging, 0xff = unknown).
// Only accept this shape: if the case UUID ever pointed at someone else's case, the wrong key yields garbage and is rejected.
static BOOL ACBPlainLooksValid(const uint8_t *p) {
    if (p[0] != 0x15) return NO;
    for (int i = 3; i <= 5; i++) {
        uint8_t v = p[i];
        if (v != 0xff && (v & 0x7f) > 100) return NO;
    }
    return YES;
}

%group CaseKey

%hookf(uint64_t, ACBParseAdv, void *mgr, void *addr, void *rec) {
    ACBPacket packet = { .manager = mgr };
    ACBPacket *outer = tPacket;
    tPacket = &packet;
    @try {
        return %orig;
    } @finally {
        tPacket = outer;
    }
}

%hookf(id, ACBSNForAddr, void *obj, id addrObj) {
    id sn = %orig;
    ACBPacket *packet = tPacket;
    if (!packet) return sn;
    packet->ident = nil;
    packet->serial = nil;
    packet->key = nil;
    if (sn || !packet->manager || !addrObj) return sn;
    NSString *a = [addrObj description];
    if (!ACBMayDecodeCaseID(a, &packet->generation)) return sn;
    NSData *key = nil;
    NSString *caseSN = ACBCaseSN(packet->manager, &key);
    if (!caseSN) return sn;
    packet->ident = [a copy];
    packet->serial = [caseSN copy];
    packet->key = [key copy];
#ifdef ACB_DEBUG
    gFaked++;
    if (ACBShouldLog(@"fake", a, 300)) ACBLog(@"serialNumberForAddress(%@) nil -> case SN %@", a, caseSN);
#endif
    return caseSN;
}

// sub_1001c8ad8 (AccessoryStatus decryption) calls ccecb_one_shot; it starts with cmp/b.hs so it is not hooked directly.
// Only act right after the tweak substituted the serial: an invalid plaintext returns an error so the parser drops it.
%hookf(int, ccecb_one_shot, const void *mode, size_t keyLen, const uint8_t *key, size_t nblocks, const uint8_t *in, uint8_t *outBuf) {
    int r = %orig;
    ACBPacket *packet = tPacket;
    if (!packet || !packet->ident || !key || keyLen != packet->key.length ||
        memcmp(key, packet->key.bytes, keyLen) != 0) return r;
    NSString *ident = packet->ident;
    NSString *serial = packet->serial;
    packet->ident = nil;
    packet->serial = nil;
    packet->key = nil;
    if (r != 0 || !outBuf || nblocks < 1) return r;
    BOOL valid = ACBPlainLooksValid(outBuf) && ACBConfirmCaseID(ident, packet->generation, serial);
#ifdef ACB_DEBUG
    if (valid) { gAccepted++; ACBMeasurePacket(outBuf); } else gRejected++;
    NSString *plain = ACBHex(outBuf, 16);
    if (ACBShouldLog(@"plain", [plain substringToIndex:12], 120))
        ACBLog(@"case AccessoryStatus %@ %@ (case=%u L=%u R=%u)", valid ? @"OK" : @"REJECTED", plain, outBuf[3], outBuf[4], outBuf[5]);
#endif
    if (!valid) {
        memset(outBuf, 0, nblocks * 16);
        return -1;
    }
    ACBNoteCaseBattery(outBuf[3]);
    return r;
}

%end

void ACBInitCaseKey(void *parseAdv, void *snForAddr, void *ecbOneShot, uint32_t keyDictOffset) {
    gKeyDictOff = keyDictOffset;
    %init(CaseKey, ACBParseAdv = parseAdv, ACBSNForAddr = snForAddr, ccecb_one_shot = ecbOneShot);
}
