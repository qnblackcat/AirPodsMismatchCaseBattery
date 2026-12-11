#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <string.h>
#if __has_feature(ptrauth_calls)
#import <ptrauth.h>
#endif
#import "Finder.h"
#import "Debug.h"

static const uint32_t kPACIBSP = 0xd503237f;

// ---- Known builds -------------------------------------------------------------------------------------------------
// File addresses (base 0x100000000) and first 8 instructions of every function. New lines come from
// `python3 -I tools/scan.py bluetoothd <label>` run on the device's /usr/sbin/bluetoothd.

typedef struct {
    const char *name;
    uint32_t keyOff;
    uint64_t addr[ACBFnCount];
    uint32_t sig[ACBFnCount][8];
} ACBKnownBuild;

static const ACBKnownBuild kKnownBuilds[] = {
    { "17.0", 0x218, { 0x10064641c, 0x100625e10, 0x10022a208, 0x10022a5d8, 0x1003c3444 },
     { { 0xd503237f, 0xa9ba6ffc, 0xa90167fa, 0xa9025ff8, 0xa90357f6, 0xa9044ff4, 0xa9057bfd, 0x910143fd },
       { 0xd503237f, 0xd10103ff, 0xa90157f6, 0xa9024ff4, 0xa9037bfd, 0x9100c3fd, 0xaa0003f4, 0x9404d911 },
       { 0xd503237f, 0xd10243ff, 0xa9055ff8, 0xa90657f6, 0xa9074ff4, 0xa9087bfd, 0x910203fd, 0xaa0303f3 },
       { 0xd503237f, 0xd102c3ff, 0xa90667fa, 0xa9075ff8, 0xa90857f6, 0xa9094ff4, 0xa90a7bfd, 0x910283fd },
       { 0xd503237f, 0xa9bd57f6, 0xa9014ff4, 0xa9027bfd, 0x910083fd, 0xb4000502, 0xaa0203f3, 0xaa0103f4 } } },
    { "17.1.1", 0x218, { 0x100645b6c, 0x100625508, 0x100228604, 0x1002289d4, 0x1003c2158 },
     { { 0xd503237f, 0xa9ba6ffc, 0xa90167fa, 0xa9025ff8, 0xa90357f6, 0xa9044ff4, 0xa9057bfd, 0x910143fd },
       { 0xd503237f, 0xd10103ff, 0xa90157f6, 0xa9024ff4, 0xa9037bfd, 0x9100c3fd, 0xaa0003f4, 0x9404d9fb },
       { 0xd503237f, 0xd10243ff, 0xa9055ff8, 0xa90657f6, 0xa9074ff4, 0xa9087bfd, 0x910203fd, 0xaa0303f3 },
       { 0xd503237f, 0xd102c3ff, 0xa90667fa, 0xa9075ff8, 0xa90857f6, 0xa9094ff4, 0xa90a7bfd, 0x910283fd },
       { 0xd503237f, 0xa9bd57f6, 0xa9014ff4, 0xa9027bfd, 0x910083fd, 0xb4000502, 0xaa0203f3, 0xaa0103f4 } } },
    { "16.1.2", 0x1f8, { 0x1005b6484, 0x10058e760, 0x1001f5e44, 0x1001f6200, 0x10036bcd8 },
     { { 0xd503237f, 0xa9ba6ffc, 0xa90167fa, 0xa9025ff8, 0xa90357f6, 0xa9044ff4, 0xa9057bfd, 0x910143fd },
       { 0xd503237f, 0xd10103ff, 0xa90157f6, 0xa9024ff4, 0xa9037bfd, 0x9100c3fd, 0xaa0003f4, 0x940474c1 },
       { 0xd503237f, 0xd10243ff, 0xa9055ff8, 0xa90657f6, 0xa9074ff4, 0xa9087bfd, 0x910203fd, 0xaa0303f3 },
       { 0xd503237f, 0xd102c3ff, 0xa90667fa, 0xa9075ff8, 0xa90857f6, 0xa9094ff4, 0xa90a7bfd, 0x910283fd },
       { 0xd503237f, 0xa9bd57f6, 0xa9014ff4, 0xa9027bfd, 0x910083fd, 0xb4000502, 0xaa0203f3, 0xaa0103f4 } } },
    { "16.0.1", 0x1f8, { 0x1005b77cc, 0x10058fca4, 0x1001f91d8, 0x1001f9594, 0x10036decc },
     { { 0xd503237f, 0xa9ba6ffc, 0xa90167fa, 0xa9025ff8, 0xa90357f6, 0xa9044ff4, 0xa9057bfd, 0x910143fd },
       { 0xd503237f, 0xd10103ff, 0xa90157f6, 0xa9024ff4, 0xa9037bfd, 0x9100c3fd, 0xaa0003f4, 0x94047310 },
       { 0xd503237f, 0xd10243ff, 0xa9055ff8, 0xa90657f6, 0xa9074ff4, 0xa9087bfd, 0x910203fd, 0xaa0303f3 },
       { 0xd503237f, 0xd102c3ff, 0xa90667fa, 0xa9075ff8, 0xa90857f6, 0xa9094ff4, 0xa90a7bfd, 0x910283fd },
       { 0xd503237f, 0xa9bd57f6, 0xa9014ff4, 0xa9027bfd, 0x910083fd, 0xb4000502, 0xaa0203f3, 0xaa0103f4 } } },
    { "16.0.2", 0x1f8, { 0x1005b77cc, 0x10058fca4, 0x1001f91f4, 0x1001f95b0, 0x10036decc },
     { { 0xd503237f, 0xa9ba6ffc, 0xa90167fa, 0xa9025ff8, 0xa90357f6, 0xa9044ff4, 0xa9057bfd, 0x910143fd },
       { 0xd503237f, 0xd10103ff, 0xa90157f6, 0xa9024ff4, 0xa9037bfd, 0x9100c3fd, 0xaa0003f4, 0x94047310 },
       { 0xd503237f, 0xd10243ff, 0xa9055ff8, 0xa90657f6, 0xa9074ff4, 0xa9087bfd, 0x910203fd, 0xaa0303f3 },
       { 0xd503237f, 0xd102c3ff, 0xa90667fa, 0xa9075ff8, 0xa90857f6, 0xa9094ff4, 0xa90a7bfd, 0x910283fd },
       { 0xd503237f, 0xa9bd57f6, 0xa9014ff4, 0xa9027bfd, 0x910083fd, 0xb4000502, 0xaa0203f3, 0xaa0103f4 } } },
    { "16.4.1", 0x1f8, { 0x1005cf1bc, 0x1005b1ff8, 0x100203814, 0x100203be0, 0x10037f420 },
     { { 0xd503237f, 0xa9ba6ffc, 0xa90167fa, 0xa9025ff8, 0xa90357f6, 0xa9044ff4, 0xa9057bfd, 0x910143fd },
       { 0xd503237f, 0xd10103ff, 0xa90157f6, 0xa9024ff4, 0xa9037bfd, 0x9100c3fd, 0xaa0003f4, 0x94047133 },
       { 0xd503237f, 0xd10243ff, 0xa9055ff8, 0xa90657f6, 0xa9074ff4, 0xa9087bfd, 0x910203fd, 0xaa0303f3 },
       { 0xd503237f, 0xd102c3ff, 0xa90667fa, 0xa9075ff8, 0xa90857f6, 0xa9094ff4, 0xa90a7bfd, 0x910283fd },
       { 0xd503237f, 0xa9bd57f6, 0xa9014ff4, 0xa9027bfd, 0x910083fd, 0xb4000502, 0xaa0203f3, 0xaa0103f4 } } },
    { "16.6.1", 0x1f8, { 0x1005cf2a4, 0x1005b20e0, 0x100203ab8, 0x100203e84, 0x10037f320 },
     { { 0xd503237f, 0xa9ba6ffc, 0xa90167fa, 0xa9025ff8, 0xa90357f6, 0xa9044ff4, 0xa9057bfd, 0x910143fd },
       { 0xd503237f, 0xd10103ff, 0xa90157f6, 0xa9024ff4, 0xa9037bfd, 0x9100c3fd, 0xaa0003f4, 0x94047029 },
       { 0xd503237f, 0xd10243ff, 0xa9055ff8, 0xa90657f6, 0xa9074ff4, 0xa9087bfd, 0x910203fd, 0xaa0303f3 },
       { 0xd503237f, 0xd102c3ff, 0xa90667fa, 0xa9075ff8, 0xa90857f6, 0xa9094ff4, 0xa90a7bfd, 0x910283fd },
       { 0xd503237f, 0xa9bd57f6, 0xa9014ff4, 0xa9027bfd, 0x910083fd, 0xb4000502, 0xaa0203f3, 0xaa0103f4 } } },
    { "16.3.1", 0x1f8, { 0x1005bd064, 0x1005a0300, 0x1001fa6bc, 0x1001faa7c, 0x10037188c },
     { { 0xd503237f, 0xa9ba6ffc, 0xa90167fa, 0xa9025ff8, 0xa90357f6, 0xa9044ff4, 0xa9057bfd, 0x910143fd },
       { 0xd503237f, 0xd10103ff, 0xa90157f6, 0xa9024ff4, 0xa9037bfd, 0x9100c3fd, 0xaa0003f4, 0x94044ac1 },
       { 0xd503237f, 0xd10243ff, 0xa9055ff8, 0xa90657f6, 0xa9074ff4, 0xa9087bfd, 0x910203fd, 0xaa0303f3 },
       { 0xd503237f, 0xd102c3ff, 0xa90667fa, 0xa9075ff8, 0xa90857f6, 0xa9094ff4, 0xa90a7bfd, 0x910283fd },
       { 0xd503237f, 0xa9bd57f6, 0xa9014ff4, 0xa9027bfd, 0x910083fd, 0xb4000502, 0xaa0203f3, 0xaa0103f4 } } },
};

// ---- bluetoothd image ---------------------------------------------------------------------------------------------

typedef struct {
    const struct mach_header_64 *mh;
    intptr_t slide;
    const uint32_t *ins;   // __TEXT,__text
    size_t n;              // instruction count
    uintptr_t base;        // runtime address of ins[0]
} ACBImage;

static BOOL ACBLoadImage(ACBImage *img) {
    memset(img, 0, sizeof(*img));
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const struct mach_header *mh = _dyld_get_image_header(i);
        if (mh && mh->magic == MH_MAGIC_64 && mh->filetype == MH_EXECUTE) {
            img->mh = (const struct mach_header_64 *)mh;
            img->slide = _dyld_get_image_vmaddr_slide(i);
            break;
        }
    }
    if (!img->mh) return NO;
    const uint8_t *lc = (const uint8_t *)(img->mh + 1);
    for (uint32_t c = 0; c < img->mh->ncmds; c++, lc += ((const struct load_command *)lc)->cmdsize) {
        const struct segment_command_64 *seg = (const void *)lc;
        if (seg->cmd != LC_SEGMENT_64 || strcmp(seg->segname, "__TEXT") != 0) continue;
        const struct section_64 *s = (const void *)(seg + 1);
        for (uint32_t k = 0; k < seg->nsects; k++, s++) {
            if (strncmp(s->sectname, "__text", 16) != 0) continue;
            img->base = (uintptr_t)(s->addr + img->slide);
            img->ins = (const uint32_t *)img->base;
            img->n = (size_t)(s->size / 4);
        }
    }
    return img->ins != NULL && img->n > 0;
}

static void *ACBSign(uintptr_t p) {
    void *fn = (void *)p;
#if __has_feature(ptrauth_calls)
    fn = ptrauth_sign_unauthenticated(fn, ptrauth_key_function_pointer, 0);
#endif
    return fn;
}

// ---- 1. Fixed table -----------------------------------------------------------------------------------------------

static BOOL ACBFromTable(const ACBImage *img, ACBTargets *out) {
    uintptr_t lo = img->base, hi = img->base + img->n * 4;
    for (size_t b = 0; b < sizeof(kKnownBuilds) / sizeof(kKnownBuilds[0]); b++) {
        const ACBKnownBuild *e = &kKnownBuilds[b];
        ACBTargets t = { .keyDictOffset = e->keyOff, .source = e->name };
        BOOL ok = YES;
        for (int f = 0; f < ACBFnCount && ok; f++) {
            uintptr_t p = (uintptr_t)(e->addr[f] + img->slide);
            BOOL match = p >= lo && p + 32 <= hi && memcmp((const void *)p, e->sig[f], 32) == 0;
            if (match) t.fn[f] = ACBSign(p);
            else if (f != ACBFnBattStatus) ok = NO;   // the debug-only function is optional
        }
        if (ok) { *out = t; return YES; }
    }
    return NO;
}

// ---- 2. Scan (same rules as tools/scan.py) ------------------------------------------------------------------------

#define ACB_NONE ((size_t)-1)

// Address of the only C string in __TEXT (outside __text) that starts with `text`, or 0 if absent / not unique.
static uintptr_t ACBFindCString(const ACBImage *img, const char *text) {
    size_t len = strlen(text);
    uintptr_t found = 0;
    int count = 0;
    const uint8_t *lc = (const uint8_t *)(img->mh + 1);
    for (uint32_t c = 0; c < img->mh->ncmds; c++, lc += ((const struct load_command *)lc)->cmdsize) {
        const struct segment_command_64 *seg = (const void *)lc;
        if (seg->cmd != LC_SEGMENT_64 || strcmp(seg->segname, "__TEXT") != 0) continue;
        const struct section_64 *s = (const void *)(seg + 1);
        for (uint32_t k = 0; k < seg->nsects; k++, s++) {
            if (strncmp(s->sectname, "__text", 16) == 0) continue;
            const uint8_t *start = (const uint8_t *)(uintptr_t)(s->addr + img->slide), *end = start + s->size, *p = start;
            while (p < end && (p = memmem(p, (size_t)(end - p), text, len))) {
                if (p == start || p[-1] == 0) { found = (uintptr_t)p; count++; }
                p++;
            }
        }
    }
    return count == 1 ? found : 0;
}

static size_t ACBFuncStart(const ACBImage *img, size_t i) {
    while (i != ACB_NONE && img->ins[i] != kPACIBSP) i--;
    return i;
}

static size_t ACBFuncSize(const ACBImage *img, size_t s) {
    size_t j = s + 1;
    while (j < img->n && img->ins[j] != kPACIBSP) j++;
    return j - s;
}

// Target index of a b/bl at i inside __text, or ACB_NONE.
static size_t ACBBranchTarget(const ACBImage *img, size_t i) {
    uint32_t w = img->ins[i];
    if ((w & 0x7c000000) != 0x14000000) return ACB_NONE;
    int64_t imm = w & 0x3ffffff;
    if (imm & (1 << 25)) imm -= 1 << 26;
    int64_t t = (int64_t)i + imm;
    return (t >= 0 && (size_t)t < img->n) ? (size_t)t : ACB_NONE;
}

static BOOL ACBIsBL(const ACBImage *img, size_t i) { return (img->ins[i] & 0xfc000000) == 0x94000000; }

// Branch sites (b and bl) to function f; returns the total count, stores up to max of them.
static size_t ACBCallers(const ACBImage *img, size_t f, size_t *sites, size_t max) {
    size_t count = 0;
    for (size_t i = 0; i < img->n; i++) {
        if (ACBBranchTarget(img, i) != f) continue;
        if (count < max) sites[count] = i;
        count++;
    }
    return count;
}

// Function using a string reference at xi. Short outlined log helpers with one caller are attributed to their caller.
static size_t ACBOwner(const ACBImage *img, size_t xi) {
    size_t s = ACBFuncStart(img, xi);
    if (s == ACB_NONE) return ACB_NONE;
    if (ACBFuncSize(img, s) < 64) {
        size_t site;
        if (ACBCallers(img, s, &site, 1) == 1) return ACBFuncStart(img, site);
    }
    return s;
}

enum { kAnchorNoKey, kAnchorSN, kAnchorAddr, kAnchorBatt, kAnchorBStat, kAnchorCount };
static const char *const kAnchors[kAnchorCount] = {
    "Decrypt AccessoryStatus ADV failed: no key",
    "getDeviceEncryptionKey SN:",
    "getDeviceEncryptionKey address:",
    "Create Battery for \"",
    "BTAccessoryMsgHandler::handleBTAccessoryGetDeviceBatteryStatusMsg",
};

static BOOL ACBScan(const ACBImage *img, ACBTargets *out) {
    uintptr_t str[kAnchorCount];
    for (int a = 0; a < kAnchorCount; a++) {
        str[a] = ACBFindCString(img, kAnchors[a]);
        if (!str[a] && a != kAnchorBStat) { ACBLog(@"scan: string %d not found / not unique", a); return NO; }
    }

    // adrp Xn + add Xn, Xn, #lo (within 16 instructions) -> owner function of every anchor (all references must agree).
    size_t own[kAnchorCount];
    for (int a = 0; a < kAnchorCount; a++) own[a] = ACB_NONE;
    BOOL conflict[kAnchorCount] = { NO };
    uintptr_t page[32] = { 0 };
    size_t pageAt[32] = { 0 };
    for (size_t i = 0; i < img->n; i++) {
        uint32_t w = img->ins[i];
        if ((w & 0x9f000000) == 0x90000000) {   // adrp
            int64_t imm = (int64_t)((((w >> 5) & 0x7ffff) << 2) | ((w >> 29) & 3));
            if (imm & (1 << 20)) imm -= 1 << 21;
            page[w & 31] = ((img->base + i * 4) & ~(uintptr_t)0xfff) + (uintptr_t)(imm << 12);
            pageAt[w & 31] = i + 1;   // 0 = never set
        } else if ((w & 0xff800000) == 0x91000000) {   // add Xd, Xn, #imm (64-bit, no shift)
            uint32_t rn = (w >> 5) & 31;
            if (!pageAt[rn] || i - (pageAt[rn] - 1) > 16) continue;
            uintptr_t t = page[rn] + ((w >> 10) & 0xfff);
            for (int a = 0; a < kAnchorCount; a++) {
                if (!str[a] || t != str[a]) continue;
                size_t o = ACBOwner(img, i);
                if (own[a] == ACB_NONE) own[a] = o;
                else if (own[a] != o) conflict[a] = YES;
            }
        }
    }
    for (int a = 0; a < kAnchorCount; a++) {
        if (a == kAnchorBStat) continue;
        if (own[a] == ACB_NONE || conflict[a]) { ACBLog(@"scan: owner of string %d missing / ambiguous", a); return NO; }
    }

    size_t fn[ACBFnCount];
    fn[ACBFnParseAdv] = own[kAnchorNoKey];
    fn[ACBFnAACPBattery] = own[kAnchorBatt];

    // Key lookup: the one function calling both getDeviceEncryptionKey helpers.
    // snForAddr: the last bl into a __text function before its call to the SN helper.
    size_t snSites[16], adSites[16];
    size_t nSN = MIN(ACBCallers(img, own[kAnchorSN], snSites, 16), (size_t)16);
    size_t nAD = MIN(ACBCallers(img, own[kAnchorAddr], adSites, 16), (size_t)16);
    size_t lookup = ACB_NONE, snCall = ACB_NONE;
    int both = 0;
    for (size_t x = 0; x < nSN; x++) {
        size_t f = ACBFuncStart(img, snSites[x]);
        for (size_t y = 0; y < nAD; y++) {
            if (ACBFuncStart(img, adSites[y]) != f) continue;
            if (f != lookup) both++;
            lookup = f;
            snCall = snSites[x];
            break;
        }
    }
    if (both != 1) { ACBLog(@"scan: key lookup candidates = %d", both); return NO; }
    fn[ACBFnSNForAddr] = ACB_NONE;
    for (size_t j = snCall - 1; j > lookup; j--) {
        size_t t = ACBBranchTarget(img, j);
        if (t != ACB_NONE && ACBIsBL(img, j) && img->ins[t] == kPACIBSP) { fn[ACBFnSNForAddr] = t; break; }
    }
    if (fn[ACBFnSNForAddr] == ACB_NONE) { ACBLog(@"scan: snForAddr not found"); return NO; }

    // Dispatcher: the only caller of the battery handler.
    size_t site;
    if (ACBCallers(img, fn[ACBFnAACPBattery], &site, 1) != 1) { ACBLog(@"scan: battery handler callers != 1"); return NO; }
    fn[ACBFnAACPDispatch] = ACBFuncStart(img, site);

    // Settings reply (debug only, optional): first bl in the message handler into a real (not log helper) function.
    fn[ACBFnBattStatus] = ACB_NONE;
    if (own[kAnchorBStat] != ACB_NONE) {
        size_t h = own[kAnchorBStat], end = h + ACBFuncSize(img, h);
        for (size_t j = h + 1; j < end; j++) {
            size_t t = ACBBranchTarget(img, j);
            if (t != ACB_NONE && ACBIsBL(img, j) && img->ins[t] == kPACIBSP && ACBFuncSize(img, t) >= 64) {
                fn[ACBFnBattStatus] = t;
                break;
            }
        }
    }

    // Key dictionary offset: first "ldr Xt, [x0, #imm]" in getDeviceEncryptionKey(address:).
    uint32_t keyOff = 0;
    for (size_t j = own[kAnchorAddr], end = j + ACBFuncSize(img, j); j < end; j++) {
        uint32_t w = img->ins[j];
        if ((w & 0xffc003e0) == 0xf9400000) { keyOff = ((w >> 10) & 0xfff) * 8; break; }
    }
    if (keyOff < 0x40 || keyOff > 0x2000) { ACBLog(@"scan: key dictionary offset %#x rejected", keyOff); return NO; }

    // Every required function must start with pacibsp and be distinct.
    for (int f = 0; f < ACBFnCount; f++) {
        if (fn[f] == ACB_NONE) continue;
        if (img->ins[fn[f]] != kPACIBSP) { ACBLog(@"scan: function %d has no pacibsp", f); return NO; }
        for (int g = 0; g < f; g++)
            if (fn[g] == fn[f]) { ACBLog(@"scan: functions %d and %d are the same", g, f); return NO; }
    }

    out->keyDictOffset = keyOff;
    out->source = "scan";
    for (int f = 0; f < ACBFnCount; f++) out->fn[f] = fn[f] == ACB_NONE ? NULL : ACBSign(img->base + fn[f] * 4);
    return YES;
}

BOOL ACBFindTargets(ACBTargets *out) {
    memset(out, 0, sizeof(*out));
    ACBImage img;
    if (!ACBLoadImage(&img)) { ACBLog(@"find: bluetoothd image not found"); return NO; }
    CFAbsoluteTime t0 = CFAbsoluteTimeGetCurrent();
    BOOL ok = ACBFromTable(&img, out) || ACBScan(&img, out);
#ifdef ACB_DEBUG
    double ms = (CFAbsoluteTimeGetCurrent() - t0) * 1000;
    if (!ok) { ACBLog(@"find: FAILED (%.1f ms), tweak disabled", ms); return NO; }
    // File addresses (as in tools/scan.py) to compare with the static analysis.
    static const char *const names[ACBFnCount] = { "parseAdv", "snForAddr", "aacpDispatch", "aacpBattery", "batteryStatus" };
    NSMutableString *s = [NSMutableString string];
    for (int f = 0; f < ACBFnCount; f++) {
        uintptr_t p = (uintptr_t)out->fn[f];
#if __has_feature(ptrauth_calls)
        p = (uintptr_t)ptrauth_strip((void *)p, ptrauth_key_function_pointer);
#endif
        [s appendFormat:@" %s=%#lx", names[f], p ? (unsigned long)(p - img.slide) : 0UL];
    }
    ACBLog(@"find: source=%s (%.1f ms) keyDict=%#x%@", out->source, ms, out->keyDictOffset, s);
    // TEST: when the table matched, run the scan as well and check that it finds the same functions.
    if (strcmp(out->source, "scan") != 0) {
        ACBTargets scan;
        memset(&scan, 0, sizeof(scan));
        CFAbsoluteTime t1 = CFAbsoluteTimeGetCurrent();
        BOOL sok = ACBScan(&img, &scan);
        double sms = (CFAbsoluteTimeGetCurrent() - t1) * 1000;
        BOOL same = sok && scan.keyDictOffset == out->keyDictOffset && memcmp(scan.fn, out->fn, sizeof(out->fn)) == 0;
        ACBLog(@"TEST scan vs table: %@ (scan ok=%d, %.1f ms, keyDict=%#x)", same ? @"SAME" : @"DIFFERENT", sok, sms,
               scan.keyDictOffset);
        if (sok && !same)
            for (int f = 0; f < ACBFnCount; f++) ACBLog(@"  %s table=%p scan=%p", names[f], out->fn[f], scan.fn[f]);
    }
#else
    (void)t0;
#endif
    return ok;
}
