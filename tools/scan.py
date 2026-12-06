#!/usr/bin/env python3
# Offline twin of Finder.m: locate the hooked bluetoothd functions from anchor strings, using only raw bytes
# (adrp/add xrefs, bl/b targets, pacibsp function starts), with the same rules as the in-process scan, and print a
# kKnownBuilds line for Finder.m.
#
# Usage: copy /usr/sbin/bluetoothd from the device (scp ip15:/usr/sbin/bluetoothd .), then
#   python3 -I tools/scan.py bluetoothd [label]
import struct, sys

PACIBSP = 0xd503237f

def load(path):
    data = open(path, 'rb').read()
    magic, cpu, sub, ftype, ncmds, sizeofcmds, flags, _ = struct.unpack_from('<IiiIIIII', data, 0)
    assert magic == 0xfeedfacf
    off = 32
    secs = {}
    for _ in range(ncmds):
        cmd, size = struct.unpack_from('<II', data, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            segname = data[off + 8:off + 24].rstrip(b'\0').decode()
            nsects = struct.unpack_from('<I', data, off + 64)[0]
            s = off + 72
            for _ in range(nsects):
                sect = data[s:s + 16].rstrip(b'\0').decode()
                addr, sz, foff = struct.unpack_from('<QQI', data, s + 32)
                secs[(segname, sect)] = (addr, sz, foff)
                s += 80
        off += size
    return data, secs

class Bin:
    def __init__(self, path):
        self.data, self.secs = load(path)
        self.taddr, tsz, self.toff = self.secs[('__TEXT', '__text')]
        self.tend = self.taddr + tsz
        self.n = tsz // 4
        self.ins = struct.unpack_from('<%dI' % self.n, self.data, self.toff)

    def a2i(self, a): return (a - self.taddr) // 4
    def i2a(self, i): return self.taddr + i * 4

    def cstr(self, text):
        """Address of the C string that starts with text (searched in every __TEXT section)."""
        hits = []
        for (seg, sect), (addr, sz, foff) in self.secs.items():
            if seg != '__TEXT' or sect == '__text': continue
            blob = self.data[foff:foff + sz]
            p = blob.find(text.encode())
            while p != -1:
                if p == 0 or blob[p - 1] == 0: hits.append(addr + p)
                p = blob.find(text.encode(), p + 1)
        return hits

    def xrefs(self, targets):
        """adrp Xn + add Xn, Xn, #lo (within 16 instructions) -> {target: [instruction index]}"""
        targets = set(targets)
        out = {t: [] for t in targets}
        page = [None] * 32
        for i, w in enumerate(self.ins):
            if (w & 0x9f000000) == 0x90000000:  # adrp
                rd = w & 31
                immlo = (w >> 29) & 3
                immhi = (w >> 5) & 0x7ffff
                imm = (immhi << 2) | immlo
                if imm & (1 << 20): imm -= 1 << 21
                page[rd] = (((self.i2a(i)) & ~0xfff) + (imm << 12), i)
            elif (w & 0xff800000) == 0x91000000:  # add x, x, #imm (64-bit, no shift)
                rn = (w >> 5) & 31
                p = page[rn]
                if p and i - p[1] <= 16:
                    t = p[0] + ((w >> 10) & 0xfff)
                    if t in targets: out[t].append(i)
        return out

    def start(self, i):
        while i >= 0 and self.ins[i] != PACIBSP: i -= 1
        return i

    def size(self, s):
        j = s + 1
        while j < self.n and self.ins[j] != PACIBSP: j += 1
        return j - s

    def branch_target(self, i):
        w = self.ins[i]
        if (w & 0x7c000000) != 0x14000000: return None  # b / bl
        imm = w & 0x3ffffff
        if imm & (1 << 25): imm -= 1 << 26
        return i + imm

    def callers(self, fi):
        return [i for i in range(self.n) if self.branch_target(i) == fi]

    def owner(self, xi):
        """Function using a string. Short outlined log helpers (one caller) are attributed to their caller."""
        s = self.start(xi)
        if self.size(s) < 64:
            c = self.callers(s)
            if len(c) == 1: return self.start(c[0])
        return s

def find(path):
    b = Bin(path)
    anchors = {
        'nokey': 'Decrypt AccessoryStatus ADV failed: no key',
        'sn':    'getDeviceEncryptionKey SN:',
        'addr':  'getDeviceEncryptionKey address:',
        'batt':  'Create Battery for "',
        'bstat': 'BTAccessoryMsgHandler::handleBTAccessoryGetDeviceBatteryStatusMsg',
    }
    saddr = {}
    for k, t in anchors.items():
        h = b.cstr(t)
        print(f'  string {k}: {[hex(x) for x in h]}')
        if len(h) != 1: return None
        saddr[k] = h[0]
    xr = b.xrefs(saddr.values())
    own = {}
    for k, a in saddr.items():
        fs = sorted({b.owner(i) for i in xr[a]})
        print(f'  owner {k}: {[hex(b.i2a(f)) for f in fs]}')
        if len(fs) != 1: return None
        own[k] = fs[0]
    res = {'parseAdv': own['nokey'], 'aacpBattery': own['batt']}

    # key lookup: the one function calling both getDeviceEncryptionKey helpers;
    # snForAddr: last call into __text before its call to the SN helper.
    sn_callers = {b.start(i): i for i in b.callers(own['sn'])}
    ad_callers = {b.start(i) for i in b.callers(own['addr'])}
    both = [f for f in sn_callers if f in ad_callers]
    print(f'  keyLookup: {[hex(b.i2a(f)) for f in both]}')
    if len(both) != 1: return None
    j = sn_callers[both[0]] - 1
    while j > both[0]:
        t = b.branch_target(j)
        if t is not None and (b.ins[j] & 0x80000000) and 0 <= t < b.n and b.ins[t] == PACIBSP:
            break
        j -= 1
    else:
        return None
    res['snForAddr'] = b.branch_target(j)

    dc = b.callers(own['batt'])
    print(f'  aacpBattery callers: {[hex(b.i2a(i)) for i in dc]}')
    if len(dc) != 1: return None
    res['aacpDispatch'] = b.start(dc[0])

    # Settings battery reply: first direct call into a __text function (not the log helper) inside the handler.
    h = own['bstat']
    j = h + 1
    while j < h + b.size(h):
        t = b.branch_target(j)
        if t is not None and (b.ins[j] & 0x80000000) and 0 <= t < b.n and b.ins[t] == PACIBSP and b.size(t) >= 64:
            break
        j += 1
    res['batteryStatus'] = b.branch_target(j) if j < h + b.size(h) else None   # debug only, optional

    # Key dictionary offset: first "ldr Xt, [x0, #imm]" in getDeviceEncryptionKey(address:).
    a = own['addr']
    key_off = None
    for j in range(a, a + b.size(a)):
        w = b.ins[j]
        if (w & 0xffc003e0) == 0xf9400000:
            key_off = ((w >> 10) & 0xfff) * 8
            break
    print(f'  keyDictOffset  {hex(key_off) if key_off is not None else None}')
    if key_off is None: return None

    for k, f in res.items():
        print(f'  {k:14s} ' + (f'{hex(b.i2a(f))}  first={b.ins[f]:08x}' if f is not None else 'not found (optional, debug only)'))
    order = ['parseAdv', 'snForAddr', 'aacpDispatch', 'aacpBattery', 'batteryStatus']
    addrs = {k: (b.i2a(res[k]) if res[k] is not None else 0) for k in order}
    sigs = {k: (b.ins[res[k]:res[k] + 8] if res[k] is not None else [0] * 8) for k in order}
    return addrs, sigs, key_off

def c_line(label, addrs, sigs, key_off):
    order = ['parseAdv', 'snForAddr', 'aacpDispatch', 'aacpBattery', 'batteryStatus']
    a = ', '.join('0x%x' % addrs[k] for k in order)
    s = ',\n      '.join('{ ' + ', '.join('0x%08x' % w for w in sigs[k]) + ' }' for k in order)
    return f'    {{ "{label}", 0x{key_off:x}, {{ {a} }},\n     {{ {s} }} }},'

if __name__ == '__main__':
    path = sys.argv[1]
    label = sys.argv[2] if len(sys.argv) > 2 else '?'
    print('==', path)
    r = find(path)
    if not r:
        print('NOT FOUND: the rules do not match this build; analyse it by hand.')
        sys.exit(1)
    print('\n// kKnownBuilds entry for Finder.m')
    print(c_line(label, *r))
