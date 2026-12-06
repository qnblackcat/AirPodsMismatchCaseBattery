# AirPodsMismatchCaseBattery — Research Notes

Goal: keep showing the AirPods **case** battery percentage (Battery widget, Control Center, popup) on an iPhone
whose AirPods set is "mismatched" (one bud was replaced with a separately purchased one).

Status: **investigation only** (version 0.0.1, debug logging tweak). No behaviour is modified yet.

## Environment

- Device: A17 Pro, iOS 17.1.1, roothide jailbreak (arm64e).
- AirPods Pro, `Product ID` 8212 (0x2014), `Vendor ID` 76 (Apple).
- One bud replaced with a retail bud. Pairing and audio work, but:
  - Find My shows **"AirPods Setup Incomplete"** and **"AirPods Mismatch – some parts are not findable"**.
  - The popup shows the case % only while the buds are inside the case with the lid open.
  - The Battery widget **never** shows a case %.
  - Taking a bud out of the case makes the case % disappear from the popup too.

## Method

A Theos/Logos tweak (`Tweak.x`) that only logs (debug build, `ACB_DEBUG`), injected into `SpringBoard`, `sharingd`,
`bluetoothd`, `bluetoothuserd`, `searchpartyd`.

Log locations (the daemons are sandboxed, so each process writes where it can; roothide paths go through `/rootfs`):

| Process | Log path on device |
|---|---|
| bluetoothd, SpringBoard | `/rootfs/private/var/mobile/tmp/ACB-<process>.log` |
| sharingd | `/rootfs/private/var/mobile/Library/Caches/com.apple.sharingd/ACB-sharingd.log` |

Static analysis: `/usr/sbin/bluetoothd` was copied to
`<local copy>/ios17.1.1-bluetoothd/bluetoothd` and analysed with REA/Hopper
(arm64e). iOS 17 runtime headers: `<local copy>/iOS-17-Runtime-Headers`.

Test scenario used for every build: buds in case → open lid near the phone for ~10 s → take one bud out, wear it and play
audio for ~10 s → put it back in the case.

## Findings

### 1. How the Battery widget gets its data

- UI side: `BCBatteryDeviceController` / `_BCPowerSourceController` (BatteryCenter). The widget runs in its own
  process and reads this directly, so a fix inside SpringBoard alone would **not** reach the widget.
- BatteryCenter builds `BCBatteryDevice` objects from **IOPS power sources** published by `bluetoothd`
  (`IOPSCreatePowerSource` / `IOPSSetPowerSourceDetails`), and coalesces Left/Right/Case parts of one accessory into a
  group (`_deviceByCoalescingDevice:`, `_isDevicePartOfPair:`).
- Observed power sources for the AirPods (SpringBoard hook on `_identifierFromPowerSourceDescription:`):
  - Only `Part Identifier = Left` and `= Right`. **There is never a `Case` power source**, even with both buds in the
    case and the lid open. `-[_BCPowerSourceController _partFromPowerSourcePartIdentifier:]` only ever saw
    `Left -> 1` and `Right -> 2`.
  - Keys: `Accessory Category = Headphone`, `Accessory Identifier` / `Group Identifier` = the AirPods Bluetooth
    address, `Product ID = 8212`, `Vendor ID = 76`, `Transport Type = Bluetooth`, `Type = Accessory Source`.
  - Resulting `BCBatteryDevice`: one device with `parts = 0x3` (left + right), no case part.
- Conclusion: the widget has no case % because nothing publishes a Case power source. This is a data-source problem,
  not a UI problem.

### 2. What `sharingd` receives (BLE advertisements)

- `SFBatteryInfo` (`setBatteryType:` / `setBatteryLevel:`) receives three battery types continuously:
  `type 1 = 0.78`, `type 2 ≈ 0.95–0.99`, `type 3 ≈ 0.96–0.99`.
  Type 1 is **assumed** to be the case (it is the lowest and matches the popup); this mapping was not verified.
- Timeline across several runs:
  - Buds in the case, lid open → types 1, 2, 3 all present.
  - A bud taken out and worn → **type 1 disappears**, only types 2 and 3 remain.
  - Bud put back in the case → type 1 returns.
- So the mismatch does **not** stop `sharingd` from receiving the case level, but the case level is simply not part of the
  data stream while the buds are out of the case. The case % loss when a bud is out is a data-availability issue, not (only)
  a mismatch filter. Whether genuine, matching AirPods keep a cached case value in the same situation was not tested.

### 3. Counterfeit flag — ruled out

- `-[SFHeadphoneProduct ignoresBatteryStatusIfCounterfeit]` returns `YES` for this AirPods product (read once in
  `sharingd`). It looked like the prime suspect.
- Experiment: forced `ignoresBatteryStatusIfCounterfeit` and `supportsCounterfeitDetection` to `NO` in all injected
  processes. Result: **no change** — the case type still disappears with the buds out, and the SpringBoard power sources
  are still Left/Right only.
- `supportsCounterfeitDetection` and `showsStatusOutOfCase` were never called in the observed flows.

### 4. `bluetoothd` internals (static analysis, iOS 17.1.1)

Relevant strings: `%@: ID %@, PowerSources Left %s, Right %s, Case %s`, `Accessory power source remove: case, %@, %@`,
`Part Identifier`, `Group Identifier`, `Accessory Source`, `Low Warn Level`. (`AdapterDetails` is **not** present in
`bluetoothd`.)

Class `CBAccessoryInfo` (inside `bluetoothd`) owns power source state with ivars for Left/Right/Case
(`powerSourceIDLeft/Right/Case`, `powerSourceDetailsLeft/Right/Case`, `cbDevice`, `primaryCBDevice`) and methods
`powerSourceUpdate`, `_powerSourceUpdateWithPartID:`, `powerSourceRemove`.

`-[CBAccessoryInfo powerSourceUpdate]` (0x10000f8e0):

```
if (cbDevice.proximityPairingProductID != 0) {
    if ((cbDevice.accessoryStatusFlags & 1) == 0) {
        release Left/Right power sources;
        _powerSourceUpdateWithPartID:"Case";
    } else if (cbDevice.batteryStateMain == 0) {
        _powerSourceUpdateWithPartID:"Left";
        _powerSourceUpdateWithPartID:"Right";
        _powerSourceUpdateWithPartID:"Case";
    }
} else {
    release Left/Right; _powerSourceUpdateWithPartID:"Case";
}
```

`-[CBAccessoryInfo _powerSourceUpdateWithPartID:]` (0x10000fa94, ~2200 lines of pseudocode): for `"Case"` it reads
`[cbDevice batteryLevelCase]` and `[cbDevice batteryStateCase]` and **only creates/updates the power source when
`batteryStateCase != 0`**; the dictionary it builds uses `Transport Type = "Bluetooth LE"` and a
`Group Identifier` value taken from a local variable (not confirmed what it holds). Otherwise the Case source is removed.

Hypothesis (unverified): `CBDevice.batteryStateCase` is 0 for this accessory, so the Case source is never created.
If true, hooking `-[CBDevice batteryStateCase]` (and `batteryLevelCase`) in `bluetoothd` would let Apple's own code
publish the Case source with no extra IOPS code.

Open contradiction: with the hooks installed (`hooked=1`, verified by comparing the method IMP before/after), neither
`-[CBAccessoryInfo powerSourceUpdate]` nor `_powerSourceUpdateWithPartID:` was ever called during the test scenario,
although Left/Right power sources were clearly being published (`Transport Type = Bluetooth`, not `Bluetooth LE`).
So the Left/Right sources observed are most likely published by a **different code path** (probably the classic/AACP
connection code in `bluetoothd`), and `CBAccessoryInfo` handles BLE-advertisement based accessories.
`-[CBClassicPeer setBatteryPercentCase:]` and the other `CBClassicPeer` battery setters were also never called.

### 5. Misc

- `SFPowerSource` has `batteryCaseAddress`; `SFHeadphoneProduct` has `hasSplitBattery`, `showsStatusOutOfCase`,
  `usesProductCaseName`; `SASHeadphonesAuthenticationManager` exposes
  `getHeadphonesAuthenticationStatusWithCompletion:` (authentication status, not yet examined).
- `BTAirPodsControlServiceClient` (bluetoothd) has `setDeviceSN:` — a possible place where serial numbers are compared.
- `-[CBClassicPeer]` has `batteryPercentCase/Left/Right/Combined/Single` and `serialNumber` properties, but they did not
  change during the tests.

### 6. The real publisher in `bluetoothd` (IOPS call-stack analysis, build 0.0.1-10)

Call stacks of `IOPSSetPowerSourceDetails` resolved in the static copy of `bluetoothd`:

- `sub_1002453bc` (0x1002453bc): logs `Publishing remote battery report %@`, creates the IOPS source if missing
  (`IOPSCreatePowerSource`) and calls `IOPSSetPowerSourceDetails`. This is the function that publishes Left/Right.
- `sub_1002289d4` (0x1002289d4): its caller, a per-connection "battery update" handler (classic/AACP path, not
  `CBAccessoryInfo`). Arguments: `arg0` = connection object, `arg1` = record `{int8 type; ...; int level (+8); int status (+12)}`,
  `arg2` = flag "publish". Logs `Create Battery for "<type>" battery, battery level %d, charging = ..., fully charged = ...`
  / `Update Battery for ...`. It keeps a `std::map<int8 type, batteryObject>` and, per type, stores the level into the
  device (`sub_1003e6b24(device, level, type)`, `sub_1003e6c78(device, chargingState, type)`) for types in the mask
  `0x10116` = {1, 2, 4, 8, 16} (AACP battery component ids: 1 = single, 2 = right, 4 = left, 8 = **case**, 16 = ...).
- **Case is explicitly excluded from publishing for Apple accessories**: after storing the value it calls
  `sub_1003e3c4c(device, ...)`; if the vendor id is `0x4c` (Apple) and `type == 8` (case) the final
  `if (arg2) publish remote battery report` block is skipped. So for Apple vendor devices this path never emits a Case
  IOPS source on purpose; the Case source is expected to come from `CBAccessoryInfo` (finding 4), which was never
  called in our tests. That explains why the widget never gets a Case source.
- The case level is therefore (probably) stored into the CBDevice/connection via `sub_1003e6b24(..., 8)` whenever the
  AACP battery message contains a case record, but never published.

Consequences / new hypothesis: for a genuine set, `CBAccessoryInfo.powerSourceUpdate` publishes Case from the
`CBDevice` values. With the mismatched set that path does not run (or `batteryStateCase == 0`).

Next experiment (debug only): hook `sub_1002289d4` (address = bluetoothd base + 0x1002289d4 - 0x100000000, use
`MSHookFunction` on the runtime address via `_dyld_get_image_vmaddr_slide(0)`; Logos `%hookf` with a computed address)
and log `arg1.type / level / status` for every call, to see (a) whether a type 8 record ever arrives, and (b) whether it
keeps arriving while a bud is out of the case.

### 7. Result of the `sub_1002289d4` log (build 0.0.1-12)

`arg1` is a packed byte record: `[type, 0x01, level, status, 0x01]` (so level/status are **bytes** at +2/+3, not ints; the
`level=`/`status=` columns of the debug build are wrong, decode `raw=` instead). Observed on the iPhone 15 Pro:

| Situation | type 2 (right) | type 4 (left) | type 8 (case) | publish flag |
|---|---|---|---|---|
| both buds in case, lid open | 100, st 1 | 100, st 1 | **77, st 2** | 1 |
| one bud taken out / worn | 100, st 1 | 100, st 1 | **255 (0xff), st 4** | 0 |
| bud back in case | 100, st 1 | 100, st 1 | 77, st 2 | 1 |

Conclusions:
- The mismatch does **not** block the case record: `bluetoothd` receives the real case level (77 %, matching the popup)
  whenever a bud is in the case.
- With a bud out, the accessory itself sends `level = 0xff` (unknown), `status = 4` (disconnected) for the case. There is no
  live case data then, on this set at least. Stock iOS cannot show it; only a remembered value can.
- Independently of the above, this code path never publishes type 8 to IOPS for Apple vendor `0x4c`, so no `Case` power
  source exists even when the level is known (explains the widget).

Chosen direction: inside `bluetoothd`, hook `sub_1002289d4`; on a type 8 record with level <= 100 remember
`(level, status)`; publish a `Part Identifier = Case` IOPS source (details cloned from the Left source captured by the
`IOPSSetPowerSourceDetails` hook: Group/Accessory Identifier, Product/Vendor ID, Transport Type, Name...), and keep
publishing the last known value when the record becomes 0xff. Value is stale while a bud is out. No `sharingd` cache needed.

### 8. Where the case's own connection is made (`CBAccessoryDaemon`), build 0.0.1-14 analysis

- The tweak publishes the Case source (last known value) and the widget now shows it, but the case still does not report
  continuously. Genuine AirPods Pro 2 keep a separate connection to the case (U1 case, own Find My identity), so the case % is
  available even when the buds are out. Our `batteryLevelCase` log found only an unrelated Find My beacon
  (`<other device address>`, rotating payload, garbage battery values); the AirPods are `<buds address>`.
- `bluetoothd` strings: `Connection monitor: skip no FindMy case ID: %@`, `findMyCaseIdentifier`, `batteryInfoCase`,
  `CaseInfo*`, `accessory-fake-add,casePercent=..,lidClosed=..` (a built-in fake-accessory debug command).
- `-[CBAccessoryDaemon _connectionMonitorFoundDevice:]` (0x10000eba8): for a scanned `CBDevice` it requires
  `CBProductInfo(productID).flags & 0x100000` (case-capable product), `deviceFlags & 0x40` and `!(deviceFlags & 0x80)`, then
  reads `device.findMyCaseIdentifier`. If it is nil it logs `skip no FindMy case ID` and does nothing; otherwise it creates a
  `CBDevice` with that identifier and a `CBConnection` (`connectionFlags 0x100`, `connectionScanDutyCycle 6`) and activates it:
  **this is the persistent connection to the case.** Throttled by a time interval (`self+0x38`).
- Hypothesis: for the mismatched set `findMyCaseIdentifier` is nil (no valid Find My case pairing record), so the monitor
  never connects to the case. Build 0.0.1-15 logs `_connectionMonitorFoundDevice` (product flags, device flags,
  `findMyCaseIdentifier`) and every `-[CBDevice setFindMyCaseIdentifier:]` call with a call stack to confirm and to find who sets it.

### 9. Result of build 0.0.1-15: the case advertises on its own, but the phone never connects to it

- `_connectionMonitorFoundDevice` for the AirPods (`<buds address>`, pid 0x2014, prodFlags `0x7c3f31`): condition passes
  (`pass=1`, requires `DvF` bit 6 `AudioOwner`, i.e. while the buds are the active audio device) but **`findMyCaseIdentifier` is
  always nil** -> "skip no FindMy case ID" -> no `CBConnection` to the case. `-[CBDevice setFindMyCaseIdentifier:]` is never called.
- The device `<other device UUID>`, BDA `<other device address>`, "Bluetooth Device" is almost certainly **the
  AirPods case**: Find My near-owner advertisement (`AMfD 4c 00 12 02 ..`, `ObjectDiscoveryNearOwner`, `DvF Connectable`),
  `accessoryStatusFlags` = `LidClosed`/`Sound`/`NeedsCnx` (case-only flags) and the UUID is stable. It is seen continuously, also
  while the buds are out. `odPK NULL`: no Find My public key is known for it (not registered in Find My for this mismatched set).
- Its battery fields (`Battery L/R/C`, `pid`) are garbage that changes on every read: the payload is encrypted/rotating and
  CBDevice mis-parses it, so it cannot be used. What *is* readable without keys: `odBS` (ObjectDiscovery battery state)
  = `Medium` / `High` (coarse), and lid/sound/needs-connection flags.
- Conclusion so far: stock iOS gets continuous case data by connecting to the case (`CBConnection`, flags 0x100) using the
  `findMyCaseIdentifier` that comes from the Find My case pairing. With the mismatched set that identifier is missing, so the
  case is never connected; the only thing left is its encrypted advertisement.

Next experiment (changes behaviour, only in bluetoothd): hook `-[CBDevice findMyCaseIdentifier]` and, for the AirPods device
(productID 0x2014) when the original value is nil, return the case's UUID above (hard-coded for the experiment; later learn it
from the `ObjectDiscoveryNearOwner` device). Then log whether `_connectionMonitorFoundDevice` creates the `CBConnection`, whether it
activates/connects, and which battery data (`batteryInfoCase`, `kCBMsgArgBatteryPercentCase`, ...) arrives.

## Corrected assumptions

- "AirPods continuously share the case % over the connection": **not observed.** With the buds out of the case, no case
  value reaches `sharingd`, and no Case power source reaches BatteryCenter.
- "The counterfeit flag blocks the case %": **disproved** (finding 3).

## Open questions / next steps

1. Find the function that really publishes the Left/Right power sources. The latest debug build hooks
   `IOPSSetPowerSourceDetails` in `bluetoothd` and logs the part, values and a call stack; read the stack to identify the
   publisher and read why it never emits a Case part (what condition, which data source).
2. If that function takes the case level from some structure that is zeroed under mismatch, patch that read (or inject the
   value) so the Case source is created by Apple's own code.
3. Fallback if the case level is simply not available while the buds are out of the case: **cache** the last case % seen by
   `sharingd` (type 1 of `SFBatteryInfo`), store it with a timestamp in a file `sharingd` can write, and have `bluetoothd`
   publish a Case power source (`Part Identifier = Case`, same `Group Identifier` / `Product ID` as the buds) from it.
   - The value will be stale whenever the lid has not been opened recently.
   - Unverified: sandbox access between `sharingd` and `bluetoothd`, and whether the widget draws the case icon for a
     synthetic part.
4. Not yet tested on a matching, genuine AirPods set, so it is unknown whether Apple itself keeps a cached case value
   while the buds are out of the case.

## 10. Active connection to the case (builds 0.0.1-17 … 0.0.1-23)

- **Throttle**: `-[CBAccessoryDaemon _connectionMonitorFoundDevice:]` throttles per case with CFPrefs domain `com.apple.bluetooth`, key
  `accessoryDaemonConnectTimes` (lowercase `a`; dict caseID -> CFAbsoluteTime), interval ivar `_prefAccessoryDaemonConnectSeconds` = 77433 s
  (~21.5 h). Stay-connected time `_prefAccessoryDaemonStayConnectedSeconds` = 30 s. Apple therefore only connects to the case about once a day.
- **The case address rotates** (Find My near-owner advertisement, private address): 48777199… (01:26–01:41), AA134FD1… (01:41–02:00),
  1DFFE0F0… (02:00–02:12), D6E1F33E… afterwards, i.e. every ~15–20 min. A hard-coded UUID only works while it is current; connecting to a stale
  address stays in `connecting` forever. The case is `objectDiscoveryProductID` 0xfffd (other near-owner devices seen: 0xfffe).
- **The case only accepts a connection while it advertises `asFl NeedsCnx` (accessoryStatusFlags & 2)**. Triggering the monitor on that flag
  (clear throttle, drop old CBConnection, call `_connectionMonitorFoundDevice:` again) produced a real BLE connection (MTU 247) at 02:12:22 that
  lasted ~20 s.
- **GATT of the case** (services): GAP, GATT, Device Information (PnP 4c00 1520), 1804, FD44 (4F86000x, notify), UARP, 2EE26CD4-… and the Apple Find
  My accessory service `87290102-3C51-43B1-A1A9-11B9DC38478B` with 6AA50001 (product data), 02 ("Apple"), 03 ("AirPods Pro"), 05 (category),
  06 (capabilities 0x3b), 07 (firmware), 08 (FMN version 1.0.1), 09 (battery type 2 = rechargeable), 0A (battery level, 1 byte; 0 = full).
  There is **no percentage characteristic**: over its own connection the case only exposes the coarse 4-level Find My battery state, the same
  information as `odBS` in the advertisement (Medium/High …).
- Consequence: an exact case % can only come from the buds' AACP link (type 8). Without it, the best always-available data is the coarse
  `odBS` of the case's near-owner advertisement (no connection required) combined with the last exact % cached.

## 11. Does the buds' AACP link survive a closed lid? (build 0.0.1-24, heartbeat log)

Test: buds in case (lid open) -> buds out and worn -> buds back in case -> lid closed. `HB` line every 10 s in bluetoothd
(`podsEvents` = `_connectionMonitorFoundDevice` calls for the AirPods; `t2/t4/t8` = AACP battery records per 10 s for right/left/case).

| Time (UTC) | State | podsEvents | t2/t4/t8 | last case record |
|---|---|---|---|---|
| 02:19:57 | buds in case, lid open | 140 | 1/1/1 | 93 %, status 2 (valid) |
| 02:20:06 | buds just removed | 61 | 10/10/10 | level 0, status 4 (case not connected) |
| 02:20:17 – 02:21:27 | buds worn | 30–56 | 0/0/0 | level 0, status 4 |
| 02:21:37 | buds back in case | 211 | 6/6/6 | 93 %, status 2 |
| 02:21:47 – 02:23:17 | lid closed | **0** | **0/0/0** | unchanged (93 %) |

Conclusions:
- With the lid closed the buds drop the AACP link and nothing reaches bluetoothd (no AirPods events, no battery records).
- A valid exact case percentage is only delivered while the buds are in the case and still connected (lid open, or just after insertion). When the buds are
  out the case record is `0/4` (not connected), which the publisher ignores.
- The case advertises `asFl` 0x7 (LidClosed | NeedsCnx | Sound) while closed; its own BLE connection exposes only the coarse 4-level Find My battery state
  (section 10). A genuine set most likely gets continuous data over an authenticated owner connection (Find My key `odPK`), which the mismatched set
  does not have. Not verified.
- If the case is charged (e.g. 50 % -> 100 %) while the lid is closed, iOS has no way to learn it on this set; the widget keeps the last exact value
  until the buds report again. The coarse `odBS` (Medium/High) does change and could be used to detect that the cache is stale.

## 12. Current tweak behaviour (build 0.0.1-24 debug)

Feature code (also in non-debug builds):
- bluetoothd: hook of the AACP battery handler (`sub_1002289d4`, resolved from the MH_EXECUTE slide, verified first instruction `pacibsp`);
  case records (type 8, level <= 100, status != 4) are stored and published as an extra IOPS power source with `Part Identifier = Case`,
  cloned from the Left/Right template, so BatteryCenter / widget / Control Center show the case percentage (last valid value is kept).
- Experimental connect-to-case code in bluetoothd (research only, candidate for removal): `-[CBDevice findMyCaseIdentifier]` returns the current case UUID
  (taken from the latest near-owner device with `discoveryFlags & 0x20000000000` and `objectDiscoveryProductID == 0xfffd`; 0xfffe are other Find My
  devices); when the case advertises NeedsCnx the throttle key `accessoryDaemonConnectTimes` is cleared, stale CBConnections are invalidated and
  `-[CBAccessoryDaemon _connectionMonitorFoundDevice:]` is re-invoked. Debug only: GATT discovery/reads and the 10 s `HB` log.

Next options: (1) keep the cached exact value and adjust it with the coarse `odBS` from the near-owner advertisement (no connection needed) and remove the
active-connection code; (2) authenticated Find My connection to the case (needs the owner key, unlikely on this set).

## 13. How a genuine AirPods Pro 2 set shows the case % with the lid closed (static, bluetoothd 17.1.1)

Answer: it is **not** a kept-alive connection. The AirPods Pro 2 case (own H2 radio, pid 0x2014 Lightning / 0x2024 USB-C) keeps
broadcasting an **encrypted BLE advertisement** with its status, and bluetoothd decrypts it with a per-accessory key from Magic Pairing.

- Advertisement parser `sub_100645b6c`: Apple manufacturer data (`4c 00`), TLV type `0x07` (Proximity Pairing), length >= 0x11, first payload byte:
  - `0x06` = **AccessoryStatus**: key from `sub_1006579c8`, decrypt with `sub_1001c8ad8`; on success logs `Decrypt AccessoryStatus ADV success`,
    marks the device (`+0x113 = 1`) and stores the plaintext (`kCBAdvDataAccessoryStatusDecrypted`). Without a key:
    `Decrypt AccessoryStatus ADV failed: no key`.
  - `0x08` = **FindMyAccessory**: AES-ECB (`ccecb_one_shot`) with a key from `sub_1001c10c4`.
- Key lookup `sub_1006579c8`: `sub_100657868` = `getDeviceEncryptionKey address:` (dict at `self[0x43]` keyed by address); if missing, it resolves the
  device and calls `sub_100657724` = `getDeviceEncryptionKey SN:` (same dict keyed by **serial number**). Keys come from Magic Pairing
  (`MagicAccEncKey`, `Cloud IRK %.16P, EncKey %.16P, Ratchet`, iCloud-synced).
- `sub_1006257c4` (`parseCurrentAACPInfo`) only for pid 0x2014 / 0x2024: reads AACP info fields of each bud (3 = bud SN, 8 = case SN, 9 = fallback) and builds
  a map `otherSN -> caseSN`. So the phone identifies the case by the **case serial reported by the buds** and decrypts the case's own advertisement with the
  key registered for that serial.
- That explains section 9: the "garbage battery values" of the case device (`E8:76:...`, rotating address) are this encrypted AccessoryStatus payload
  read without decryption.

Hypothesis for the mismatched set (to verify with logs): the replaced bud does not know / report the case serial or the key for it, so the case ADV
hits `no key` and the case % is only available over the buds' AACP link (lid open). Next experiment: log `sub_1006579c8` (return value, address) and the
`no key` path, and log `sub_1006257c4`'s otherSN/caseSN pairs on the test iPhone.

Debug build for this (group `BTKey`, only initialised with `ACB_DEBUG`): hooks `sub_100645b6c` (parser, marks the thread), `sub_1006579c8`
(key lookup, logs address + FOUND/NO KEY + key dict at `mgr+0x218`: keys, lengths, 2-byte fingerprint), `sub_100657868` / `sub_100657724`
(lookup by address / by SN), `sub_100625508` (address -> SN) and `ccecb_one_shot` (only inside the parser; labelled AccessoryStatus when the key lookup
just succeeded, else FindMyAccessory; logs in/out blocks). `sub_1001c8ad8` itself is not hooked (prologue `cmp x3,#0x10; b.hs` is unsafe to patch).
The HB line adds `ASkey ok/fail` and `ASdecrypt ok/fail` per 10 s. Every address is checked against its first instruction before hooking.

### 13a. Result of build 0.0.1-25 (iPhone 15 Pro, 02:37 UTC)

- All addresses resolved (first instruction matched); bluetoothd stable.
- Key dict at `mgr+0x218` has 4 entries, **all the same 16-byte key**: bud SNs `<bud serial 1>`, `<bud serial 2>`, `Public <buds address>`
  and a 10-character key (most likely the **case serial**, `<case serial>` below). So the key for the case exists.
- The case AccessoryStatus ADV comes from `Random <case address>` (CBDevice `<case UUID>`, same as `gACBCaseID`):
  `getDeviceEncryptionKey(address=Random …) -> 0`, `serialNumberForAddress(<case UUID>) -> (null)`, `getDeviceEncryptionKey(SN=nil) -> 0`
  => `NO KEY`. The missing link is **rotating case address -> case SN** (the `self[0x10]` device map of the `0xb88` singleton), not the key.
- The FOUND lookups (`Public A4:16:…`) come from the second caller `0x100645430` (`decryptProximityPairingPayload`, the buds' own Proximity Pairing
  ADV), not from the case ADV parser; that is why `ASdecrypt` stayed 0.

Build 0.0.1-26 (debug experiment): when `sub_100625508` returns nil inside the parser for the current case UUID, return the 10-char SN from the key dict,
so Apple's code looks up the key by SN and decrypts the case ADV. Logs `AccessoryStatus(case adv) decrypt … out=` and HB `caseADVkey/caseADVdecrypt/snFake`.

### 13b. Result of build 0.0.1-26 (02:41 UTC): the case advertisement decrypts, Apple publishes the case itself

- With `serialNumberForAddress(<case UUID>) -> <case serial>` (snFake), the case ADV key is FOUND and decrypts: HB `caseADVkey 92/0, caseADVdecrypt 92/0`.
- Plaintext of the case AccessoryStatus ADV: `15 20 02 5c ff e4 50 6f 00 00 00 00 cd 1a 00 00` -> byte 3 = `0x5c` = **92 %**, equal to the AACP case value.
  (Buds' Proximity Pairing plaintext: `05 64 e4 5c …` = L 100, R 0x80|100 (charging), case 92.)
- Apple's own path now runs: `-[CBAccessoryInfo _powerSourceUpdateWithPartID:"Case"]` with `stateCase=2 levelCase=0.92`, and publishes
  `Name = AirPods Case`, `Transport Type = Bluetooth LE`, `Part = Case`, 92 % via `IOPSSetPowerSourceDetails`. So the genuine mechanism is confirmed:
  decrypted case ADV -> CBDevice battery fields -> CBAccessoryInfo -> IOPS. No connection to the buds is needed.
- Side effects to fix: the case CBDevice identifier follows the rotating private address (no IRK for the case), so every rotation creates a new
  `AirPods Case` source (seen for both `<case UUID 1>` and `<case UUID 2>`), plus extra Left/Right parts on the case UUID; our own IOPS Case source still
  exists too (7 BatteryCenter devices). Lid-closed behaviour not yet tested.

### 13c. Lid closed with build 0.0.1-26 (02:42–02:44 UTC)

- 02:42:03: decrypted case ADV byte 2 `0x02 -> 0x0a` and `asFl` LidClosed=1. From 02:42:22 the AACP link is gone (`podsEvents=0`, no type 2/4/8 records).
- The case ADV keeps arriving and decrypting with the lid closed (0–2 per 10 s, sparser than lid open), always 92 %; Apple keeps calling
  `_powerSourceUpdateWithPartID:Case` with `levelCase=0.92` (case pid seen by CBAccessoryInfo = 0x2015).
- SpringBoard: at 02:43:07 both Apple `AirPods Case` sources (92 %) still present; at 02:44:37 they are gone (3 devices left, only our cached Case source
  `<user>'s AirPods Pro`, parts 0x4, 92 %). Who removed them is unknown (no remove hook yet).

Build 0.0.1-27 (debug): logs `-[CBAccessoryInfo powerSourceRemove]` (with seconds since the device was last found and a call stack),
`IOPSCreatePowerSource` / `IOPSReleasePowerSource` (with the part/name/transport last set for that id), and in `CBAccessoryDaemon`
`_accessoryDiscoveryFoundDevice:` for pid 0x2014/0x2015 (gap since previous find), `_accessoryDiscoveryEnsureStarted/Stopped`, `_screenOnChanged`.

### 13d. Result of build 0.0.1-27 (02:49–02:53 UTC): Apple removes the LE sources when the screen turns off

- Lid closed: the classic/AACP Left/Right sources (`Transport Type = Bluetooth`, acc `A4:16:…`) are released at 02:49:57–58 (buds disconnect).
  The case keeps advertising; `_accessoryDiscoveryFoundDevice:` sees pid 0x2015 (`asFl=0x1` LidClosed, case 0.93 -> 0.95 while charging, st1).
- 02:50:11 screen off: `_screenOnChanged -> _accessoryDiscoveryEnsureStopped -> -[CBAccessoryInfo powerSourceRemove]` (lastFound 0.0 s ago)
  -> `IOPSReleasePowerSource` for the LE Left, Right and **Case** sources (acc = case UUID). No ADVs are processed while the screen is off
  (caseADVkey 0/0).
- 02:53:29 screen on: `_accessoryDiscoveryEnsureStarted`, the case is found within 0.4 s (gap 198 s), and Apple recreates Left/Right/Case LE sources
  with the fresh value (Case 95 %, charging).
- So the removal is by design (scanning only while the screen is on), not a failure; a genuine set behaves the same way. The widget is refreshed
  as soon as the screen turns on.
- Conflict: our own Case source (BTBatt/ACBPublishCase) now clones the LE Left/Right template (same accessory id as the case) and still holds the
  stale AACP value (93 %) next to Apple's 95 %.

## 14. Version 0.1.0: the fix (replaces section 12)

Only `bluetoothd` is injected (filter, `INSTALL_TARGET_PROCESSES`, postinst/postrm). Everything from 0.0.1 (own IOPS Case source, AACP battery hook,
connect-to-case experiment, counterfeit/sharingd/SpringBoard hooks) is removed; the 0.0.1-27 source is not kept in the repo.

- `CaseTrack`: `-[CBDevice updateWithCBDevice:]` / `setAccessoryStatusFlags:` remember the current case UUID (near-owner ADV,
  `discoveryFlags & 0x20000000000`, `objectDiscoveryProductID == 0xfffd`).
- `CaseKey`: inside the ADV parser `sub_100645b6c` and key lookup `sub_1006579c8`, when `sub_100625508` returns nil for the current case UUID, return the
  case SN = the only 10-character, space-free key of the key dict (`mgr+0x218`) whose value is 16 bytes. With 0 or >1 candidates nothing is substituted.
- Safety gate in `ccecb_one_shot` (only right after a substitution): the plaintext must look like the observed case AccessoryStatus
  (`p[0] == 0x15`, bytes 3..5 = 0..100 with optional 0x80 charging bit, or 0xff); otherwise the decrypt returns an error and the parser drops the ADV.
  Protects against a wrong case UUID (e.g. someone else's case nearby) producing garbage.
- All three functions are verified by their first 32 bytes (iOS 17.1.1 bluetoothd); on mismatch the tweak installs no hook.
- Debug build: logs case id changes, substitutions, accepted/rejected plaintexts, IOPS set/release, and a 30 s HB (`snFaked/accepted/rejected`).

Known limits: works only while the screen is on (Apple stops accessory scanning when it turns off, by design); one extra `AirPods Case` source may
appear when the case address rotates until the next screen-off; the `p[0] == 0x15` rule is from this set only (check `REJECTED` lines in debug logs).

### 14a. Duplicate "AirPods Case" in the widget (0.1.0-1, 03:11 UTC)

At 03:11:39 the case address rotated (`EEC65C58…` -> `1C8EF2E9…`). `CBAccessoryDaemon` keeps one `CBAccessoryInfo` per CBDevice UUID
(`_accessoryInfoMap`), so it created a second Case IOPS source for the new UUID and left the old one (last set 03:11:35) until the next screen-off.
Fix (0.1.0-2): `CaseTrack` remembers previous case UUIDs; in `-[CBAccessoryDaemon _accessoryDiscoveryFoundDevice:]` (daemon queue), when the current case
UUID is found, every `_accessoryInfoMap` entry for a previous case UUID gets Apple's own `-powerSourceRemove` and is removed from the map
(debug log: `remove stale case info`). The debug build also logs every accepted case packet (`pkt gap=…`), a 30 s gap histogram, screen/scan events,
and uses millisecond timestamps.

## 15. Settings (Bluetooth > AirPods page) does not show the case with a bud out (0.1.0)

- Settings does not use IOPS: `-[BluetoothDevice batteryStatus:]` (BluetoothManager) sends `kCBMsgIdAccessoryGetDeviceBatteryStatusMsg`.
  In bluetoothd the handler is `sub_1005457a0` (logs `BTAccessoryMsgHandler::handleBTAccessoryGetDeviceBatteryStatusMsg`); it calls
  `sub_1003c2158(mgrID, device, out)`, which fills 5 x `{uint8 level; uint32 isCharging}` in the order Single, Right, Left, **Case**, Combined
  (reply keys `kCBMsgArgBatteryPercent*` / `kCBMsgArgBatteryIsCharging*`).
- Those values are the ones the AACP battery handler `sub_1002289d4(conn, rec, publish)` stores with `sub_1003e6b24(device, level, type)` /
  `sub_1003e6c78(device, state, type)`. `rec` = `[type, 0x01, level, status, 0x01]`, only bytes 0/2/3 are read; stored charging state
  = `status 0 -> 3, 1 -> 1, 2 -> 2, else 0`. The handler returns a pointer (x23).
- With a bud out, the case record is level 0xff/0 with status 4 (sections 7, 11), so Settings hides the case. The decrypted case ADV
  (section 13b) never reaches this storage.
- Fix (`CaseBattery.x`): the accepted case AccessoryStatus byte 3 is remembered (`ACBNoteCaseBattery`); a type 8 record with status 4 or
  level > 100 is replaced by `[8, 01, level, 1 (charging) | 2, 01]` from that value before `%orig`. For vendor 0x4c the handler never
  publishes type 8 to IOPS, so the widget gets no extra source. Debug: `AACP case rec ...` lines, HB `aacpSubst`, and
  `GetDeviceBatteryStatus (Settings) ...` (hook of `sub_1003c2158`) to see what Settings receives.
- Limit: the buds send a case record only when their state changes (section 11), so the value Settings shows is the one at the time a bud
  left the case; it is not refreshed from later case ADVs while the buds stay out (not implemented: needs the device pointer and the
  change notification).

### 15a. Feeding later case values while the buds are out (0.1.0-6)

- The handler's only caller is `sub_100228604(mgr, addr, count, recs)` (reached from the lambda `sub_10024029c`, `mgr` = global
  singleton at `0x10096cd48`). It resolves the buds' device from the 6-byte address (`sub_100411da0`), locks the mutex at `mgr+0x168`,
  finds the per-device entry in the vector `mgr+0x150..0x158`, then for each 5-byte record: status 3/4 -> `sub_1002287f0(entry, type)`
  (removes that battery) and `handler(entry, rec, publish = status not 3/4)`.
- `CaseBattery.x` hooks it to remember `mgr`, the address and the current dispatch queue of the last real case record. While the last
  real case record was "not connected", every change of the advertised case value is fed as `[08 01 level 1|2 01]` through
  `sub_100228604` on that queue, so the device is looked up again each time and no internal pointer is kept. A global (`com.apple.root.*`)
  queue disables feeding. Debug: `AACP dispatch queue ...`, `push case rec ...`, HB `aacpPush`.
- Result 0.1.0-6 (05:46–05:47 UTC): queue `AACPService` (serial), 8 pushes, Settings got `case=90/1` / `90/0` after each, also with the lid
  closed. Settings only rereads when the page is reopened (no live refresh). Plugging the cable in made the advertised charging bit flap
  3 times in 1.4 s, so 0.1.0-7 feeds a value only after it has stayed the same for 2 s (`dispatch_after` + generation counter on the AACP queue).

## 16. Other iOS versions: fixed table + scan (0.1.0-8)

- iOS 16.3.1 (iOS 16 test device, build 20D67) bluetoothd copied to `<local copy>/ios16.3.1-bluetoothd/`. All anchor strings exist
  unchanged. Same functions found at parseAdv `0x1005bd064`, snForAddr `0x1005a0300`, aacpDispatch `0x1001fa6bc`, aacpBattery `0x1001faa7c`,
  batteryStatus `0x10037188c`; prologues identical to 17.1.1 (except a bl offset in snForAddr). Checked by hand: record bytes 0/2/3, Apple
  vendor 0x4c + type 8 skip (only pid 0x2014 on 16.3.1), dispatcher stride 5 / status 3-4 / mutex +0x168 / vector +0x150, parser passes its own
  mgr to the key lookup. **Different: key dictionary at mgr+0x1f8** (0x218 on 17.1.1). ObjC classes/selectors used by CaseTrack exist on 16.3.1.
- Rules (Finder.m, offline twin `tools/scan.py`):
  - parseAdv = owner of `Decrypt AccessoryStatus ADV failed: no key` (an outlined log helper < 64 instructions with one caller is attributed
    to that caller);
  - aacpBattery = owner of `Create Battery for "`; aacpDispatch = function of its only b/bl caller;
  - key lookup = the only function calling both owners of `getDeviceEncryptionKey address:` and `getDeviceEncryptionKey SN:`; snForAddr = last
    bl into a pacibsp function before its call to the SN helper;
  - batteryStatus (debug) = first bl in the owner of `handleBTAccessoryGetDeviceBatteryStatusMsg` to a function of >= 64 instructions;
  - key dictionary offset = first `ldr Xt, [x0, #imm]` in the address helper.
  Every string must be unique, every xref must agree, every result must start with pacibsp and be distinct, otherwise nothing is hooked.
  The rules reproduce all 17.1.1 addresses.
- Order: fixed table (address + 32-byte signature per function) first, scan only if no entry matches. Debug build also runs the scan when
  the table matched and logs `TEST scan vs table: SAME/DIFFERENT`. New table lines: `python3 -I tools/scan.py bluetoothd <label>`.
- Untested on iOS 16: near-owner flag `0x20000000000` / case product 0xfffd, plaintext `p[0] == 0x15`, and whether that device has the Magic Pairing key.
- Result 0.1.0-7 on the iOS 16.3.1 test device (06:00 UTC): `find: source=16.3.1 (0.1 ms) keyDict=0x1f8`, `TEST scan vs table: SAME (126.8 ms)`. The bluetoothd
  log on iOS 16 is in `/private/var/tmp` (sandbox). The case battery itself was **not tested** on iOS 16 (AirPods not paired with the iOS 16 test device, by choice).
