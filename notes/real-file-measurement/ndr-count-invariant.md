<!-- Copy of the real-file measurement record kept with the plugin, 2026-12-29. Local paths are shortened. -->

# ndr-count-invariant: released 1.0.2 on set A (M5 before-numbers)

Date: 2026-12-29. Route A (raw PE bytes, no BN). Plugin code not edited.

## Version and copy used

- Released tag 1.0.2, exported by `git archive 1.0.2` to `bn-measure/_released/ndr-count-invariant` (plugin.json version 1.0.2).
- Orchestrator `orchestrator.status {probe_plugins:true}` with `--plugins-root bn-measure/_released`
  (saved: `runs/setA/ndr-count-invariant/_status.json`): row `location = bn-measure/_released\ndr-count-invariant`,
  `version = 1.0.2`, state available. Search paths: `[_released, tools-dir/bn-extensions]`, so the released copy won.
- The direct runner also asserted `ndr_count_invariant.__file__` lies under `_released`.
- Rows were produced two ways and agree on every file: direct `analyze_bytes` + `export_json` (the ExportTask path) and the
  orchestrator tool `ndr-count-invariant.scan`, paged with limit 1000 (`_orch_totals.json`: paged == total == direct stats for all 12).

## Files (set A, 12 of 12 run)

| file | path | sha256 | bytes | wall s |
| --- | --- | --- | --- | --- |
| srvsvc.dll | bn-plugin-lab/work/bn-ext/binaries/srvsvc.dll_10.0.26100.10248_42DCC9D46e000/srvsvc.dll | b0a8ea88f1a43a41dfd544c2aeaa5048e0731121f5d8dea119ab89e2a99b2316 | 434176 | 0.02 |
| StorSvc.dll | bn-plugin-lab/work/bn-ext/binaries/StorSvc.dll_10.0.26100.10248_E2AE99FEea000/StorSvc.dll | 6be92ca57e2fdb7b070a5d64b81a28e014c61d0b97613b51043ab77fb3705f16 | 917504 | 0.00 |
| trkwks.dll | bn-plugin-lab/work/bn-ext/binaries/trkwks.dll_10.0.29698.1000_F40B4E7823000/trkwks.dll | 0822558b8a449fe60db4fbd706975e9a314464de991118639e72e6687310d15d | 139264 | 0.01 |
| appinfo.dll | bn-plugin-lab/work/bn-ext/binaries/appinfo.dll_10.0.26100.10248_E0E857F87d000/appinfo.dll | 0a2256ce353e737f12fb6fa256dc929e97df011b246429363c7b075f67d958c5 | 503808 | 0.08 |
| combase.dll | bn-plugin-lab/work/bn-ext/binaries/combase.dll_10.0.26100.10248_F6477D9E3a5000/combase.dll | 760ac8db83a3c80bdb488068a9fe487b1446018748c5f1f8f740b4486e22bb2c | 3892144 | 0.00 |
| lsasrv.dll | Windows/System32/lsasrv.dll | 2e8938ae50bd85a6047aa3ac9a4ae1554a90c59598ae96598d0a67464e3f3fe0 | 1929216 | 0.02 |
| samsrv.dll | Windows/System32/samsrv.dll | 0cfd6220e366d152c119a7188b34280fbbdea6f9aba6cb75ffc7607e4a9eba0b | 1011712 | 0.01 |
| termsrv.dll | Windows/System32/termsrv.dll | 8b04acb1b043a5e9ab80660ba32017520d2d82cb3ac936f2ba356a8badd858cf | 1327104 | 0.19 |
| lsm.dll | Windows/System32/lsm.dll | e06521fd3d12498c986423ae6b9981c8913badf3e4e229f9ab60bac75ccdd9e4 | 999424 | 0.48 |
| wevtsvc.dll | Windows/System32/wevtsvc.dll | 4ce2ecdee2ad5a0e61647ef6173c8b339a9805426275935cb2e0a416af1f870c | 1249280 | 0.00 |
| dhcpcore.dll | Windows/System32/dhcpcore.dll | 6f89029dfbb59cab0e07618dad8f7e1c2de78fa675c554c94608f2948afb9eff | 482696 | 0.00 |
| tapisrv.dll | Windows/System32/tapisrv.dll | caaae68ea281dbd86a593d796471e1d1900a7a2a753c7feef1d1008dff25e698 | 393216 | 0.00 |

Rows: `bn-measure/runs/setA/ndr-count-invariant/<name>.json`. All 12 runs finished cleanly without a crash, hang or
exception; `truncated` is false and `stats.findings == len(findings)` in every file.

Per-file rows (plugin / answer key / matched / fallback-scan rows / warnings):
srvsvc 46/46/46/0/0, StorSvc 5/14/4/0/0, trkwks 9/8/8/0/0, appinfo 643/2/0/643/1, combase 2/2/2/0/0, lsasrv 62/69/62/0/0,
samsrv 22/22/22/0/0, termsrv 2009/39/39/1970/2, lsm 1185/13/13/1172/1, wevtsvc 12/20/12/0/0, dhcpcore 10/12/10/0/0, tapisrv 2/2/2/0/0.

## Route B

Facts exist for 6 files (srvsvc, StorSvc, trkwks, appinfo, lsasrv, lsm). Not run (no facts): combase.dll, samsrv.dll,
termsrv.dll, wevtsvc.dll, dhcpcore.dll, tapisrv.dll. The core consumes raw bytes only, so route B is the same core run on
the bytes whose sha256 the facts carry; the answer key was re-run now with `oracle.py <pe> <facts>`
(`runs/setA/ndr-count-invariant/routeB/*.oracle.json`) and is identical to the route-A key on all 6.
Fidelity: facts sha256 == file sha256 (6/6); every plugin interface (uuid + VA) equals a BN `rpc_interfaces` row
(3/3, 2/2, 2/2, 7/7, 13/13, 11/11) with equal dispatch counts; every handler VA the plugin lists is a BN function start
(73/73, 48/48, 6/6, 31/31, 158/158, 76/76); capstone on 4 srvsvc handlers shows function prologues/thunks.
Type-string bytes of flagged records were read with pefile (below).

## Answer-key match (key: interface, invariant, type_offset; severity and element size must agree)

| slice | right / total |
| --- | --- |
| all rows | 220 / 4007 by key (5.5%); 222 / 4007 with the 2 byte-verified extras |
| severity high | 112 / 697 by key; 114 / 697 with extras (16.4%) |
| severity medium | 108 / 3310 (3.3%) |
| size-multiply-wrap | 173 / 866 (+2 extras = 175) |
| client-length-bound | 31 / 2474 |
| offset-mismatch | 16 / 667 |
| rows reached from a procedure parameter | 220 / 222 by key, 222 / 222 with extras |
| rows from the fallback byte scan (param -1) | 0 / 3785 |

Extras verified from bytes: trkwks 300f3532 type 160 (FC_BOGUS_ARRAY, pointer FC_ULONG conformance, element
FC_EMBEDDED_COMPLEX -> FC_FORCED_BOGUS_STRUCT memory size 0x248 = 584) and StorSvc 28942101 type 276 (element struct 0x220 = 544).
Both are correct per the row definition; the oracle lacks them (oracle gap).

Required places (oracle rows not via user_marshal): 220 / 239 found (92.1%).
Documented cases (all oracle rows, by kind): size-multiply-wrap 173 / 202, client-length-bound 31 / 31, offset-mismatch 16 / 16;
total 220 / 249 (88.4%). Interface rows: 64 / 64 real interfaces found, procedure counts equal 64 / 64, 2 extra rows
(client interfaces, noted as such).

## Blind judgment from bytes (48 rows, fixed stride over all rows in set-A order, plugin confidence ignored)

`runs/setA/ndr-count-invariant/_blind48.json`. Check: byte at TypeFormatString+type_offset must be the named FC, alignment
byte 0/1/3/7, descriptors field-driven with a valid base FC, element size read from the record.
Right 3 / 48 (all 3 rooted rows), wrong 40 / 48 (all fallback rows), undecided 5 / 48 (fallback rows whose bytes happen to
pass the pattern test but sit at offsets no parameter reaches, with sizes like 28680). Undecided share 10.4%.
Examples of wrong rows: appinfo 0f738e20 type 44598 FC_CVARRAY: alignment byte 0x54, not a record start; termsrv 5766c038
type 84128: element_size 61464, "pointer field FC_SHORT at offset -12268"; lsm c938b419 type 43552: conformance kind normal
with base FC 0 (invalid).

## Pass line

| criterion | result |
| --- | --- |
| >=95% right among highest severity | FAIL: 114 / 697 high rows (16.4%) |
| >=85% right among all rows | FAIL: 222 / 4007 (5.5%) |
| >=85% required places | PASS: 220 / 239 (92.1%) |
| >=80% documented cases | PASS: 220 / 249 (88.4%) |
| no crash / hang / silent cut / wrong count | PASS for crash, hang, cut, count; but 29 rows are silently missed (defect 2) |
| >=5 of top 20 worth following, shows more than plain views | FAIL: 0 / 20 |
| README / plugin.json true on real files | FAIL (see below) |

Overall: FAIL.

## Top-20 auditor read

The global top 20 in the plugin's own rank (severity, then element size) are all fallback-scan rows from termsrv 5766c038,
lsm c938b419 and appinfo 0f738e20 with element sizes 61463 to 65280 and descriptors such as "pointer field FC_DOUBLE at
offset -12262 FC_UNKNOWN_e0": 0 of 20 worth following up. Among rooted rows only, the top 20 are real size_is arrays of
large structs (lsm 88143fd0 type 816 esz 348, srvsvc 4b324fc8 type 3192 esz 312, dhcpcore type 1048 esz 224 ...); about 5
are unbounded counts on large elements that an auditor might glance at, two (trkwks type 160/640) have range 1..1 so they
cannot wrap. Imports, strings and xrefs do not show size_is/length_is correlations, so the rooted rows do show something
plain views do not, but the ranking buries them under the junk.

## Defects

1. Fallback byte scan floods the report with garbage rows ranked first. When a parameter root does not decode, the scan
   treats every byte equal to an array/struct opcode as a record: 3785 of 4007 rows (94%), 0 in the key, 40/45 sampled
   provably not record starts. Triggered on PDB-backed, non-stripped interfaces whose procedures do decode
   (appinfo 0f738e20, 1 procedure, warning "110 type(s) could not all be decoded (first at type offset 0x9f8)"; bytes at
   0x9f8 are `1a 81 69 2e 25 5f ...`, not a record, so the walk had already gone off track; termsrv 5766c038 (0xc9a);
   lsm c938b419 (0x6a4)). The oracle decodes the same interfaces with 0 errors. Root cause of the bad walk: not verified.
   Rows carry severity high and no low-confidence mark; only `param = -1` tells them apart.
2. Arrays of pointers are never reported as size-multiply-wrap. `fmt.py _element` returns size 0 for FC_RP/FC_UP/FC_OP/FC_FP
   and FC_POINTER elements, so `[size_is(n)] T**`-style arrays (8-byte elements on x64) are dropped: 29 key rows missed, e.g.
   lsasrv 12345778 type 3412 proc 62 (FC_BOGUS_ARRAY esz 8), wevtsvc f6beaff7 type 708 proc 9, dhcpcore 3c4728c5 type 898
   proc 29, appinfo fd7a0523 type 552/598 proc 0. A further 10 StorSvc 44d1520b rows reached only via user_marshal are not
   reached (not counted as required).
3. Fallback rows report `param: -1` in JSON; the claim doc describes '-' (cosmetic).

## readme_untrue (released README.md / plugin.json, checked on set A)

- "A stripped interface whose procedures do not decode falls back to a best-effort scan of the type format string." The
  fallback fired on non-stripped interfaces whose procedures did decode (appinfo 0f738e20, termsrv 5766c038, lsm c938b419).
- Setting text "when an interface's procedure format string cannot be decoded, scan its type format string ... so the
  invariants still run": same files; the interface row says decoded yes, 1 procedure, and the scan still ran.
- "decodes the procedures and the type graph their parameters root (including the pointees of structure members, pointer
  layouts and union arms)": 110 / 749 / 5402 types left undecoded on those three interfaces, which the oracle decodes.
- "size-multiply-wrap: element_size times a client-settable count" for the "conformant and varying arrays ... it reaches":
  arrays of pointers (esz 8) are reached but never reported (defect 2, 29 rows).
- "Findings are ranked by severity and element size" is literally true but places garbage first (not counted as untrue).
- plugin.json "every read range-checked ... malformed input ends in the plugin's own parse error": not contradicted on set A
  (no exceptions); fuzz claim not verified.

## Known weak point

Not one of the listed weak points (security-verdict-discipline, driver-triage, double-fetch-userbuffer): not applicable.

## Set B decision

Date: 2026-12-29. Independent deciding judge, held-out set B. Plugin code not edited. Route A (raw PE bytes).

Versions:
- RELEASED = `git archive 1.0.2` -> `bn-measure/_decideB/ndr-count-invariant/released` (plugin.json 1.0.2).
- FIXED = checkout HEAD `b99c764` ("Scan the type string only when no procedure decodes, size pointer array elements") at
  `suite/ndr-count-invariant` (plugin.json still 1.0.2; working tree clean).
- Both run through the ExportTask path (`analyze_bytes` + `export_json`) in a fresh process per file
  (`_decideB/ndr-count-invariant/scripts/run_plugin.py`); every run asserted `ndr_count_invariant.__file__` under the
  version root and `binaryninja` absent from `sys.modules` (18/18 files, both versions).
- Answer key rebuilt now with the frozen `oracle/ndr-count-invariant/oracle.py` into `_decideB/ndr-count-invariant/key/A`
  (route A) and `key/B` (with facts). Rows are matched as on set A.
- Artefacts: `_drive.json`, `_compare.json`, `_top20_fixed.json`, rows `released/_rows/*.json`, `fixed/_rows/*.json`.

### Files (set B: 12 subject + 6 negatives, all run)

| file | path | sha256 | role | facts |
| --- | --- | --- | --- | --- |
| spoolsv.exe | bn-plugin-lab/work/bn-ext/binaries/spoolsv.exe_10.0.19041.1052_3A1AEC78ca000/spoolsv.exe | 9173a9237b82b7a2bf80d7d70ff65f09a89097cb32f04725b861d8faf6515f9a | B | yes |
| AppXDeploymentServer.dll | bn-plugin-lab/work/bn-ext/binaries/AppXDeploymentServer.dll_10.0.26100.10248_BB52F3C1620000/AppXDeploymentServer.dll | 91748a71fbec53f17e16402326085d9a4fcd250eafdf29a2184ccfdbd73c4e2d | B | yes |
| schedsvc.dll | bn-plugin-lab/work/bn-rd/binaries/schedsvc.dll_10.0.26100.9974_F5DF87ACec000/schedsvc.dll | 8854c53d903aef6f3ff705156a44bf59dd4c6edc37a553ab0907e5a2033e35a4 | B | yes |
| appidsvc.dll | bn-plugin-lab/work/bn-ext/binaries/appidsvc.dll_10.0.26100.8457_B8576D331d000/appidsvc.dll | 0505c43da0a303f6c5a4b0f48727744a7f55d8ab88adf54c7350d6ef75cfe0f6 | B | yes |
| rpcrt4.dll | bn-plugin-lab/work/bn-ext/binaries/rpcrt4.dll_10.0.26100.10248_278B5E99118000/rpcrt4.dll | ef2659839f09392846c24488d498f6cf0da8a34db433f07fc7e374d46f16f538 | B | yes |
| rpcss.dll | Windows/System32/rpcss.dll | 73af4e0257056cc1f2fbb863180456466cb14ff2993a55378379fbb56c9386c7 | B | no |
| MPSSVC.dll | Windows/System32/MPSSVC.dll | d8ad50965070238e3dcf5279ecd7c96296c3f08db385a206aaf0e44c79de131c | B | no |
| netlogon.dll | Windows/System32/netlogon.dll | fdf4731370515edc1714e939f516ddda4efceb088787c7b87e20299a61373cd9 | B | yes |
| wkssvc.dll | Windows/System32/wkssvc.dll | 1ad5ad9e2cd02b7658596fb2a9a67d27b2440052445bb258427183c4f46572c0 | B | no |
| dnsrslvr.dll | Windows/System32/dnsrslvr.dll | d7d386103e74b64a0cdfe7727d8f188d6437949f1dee55dcd841b8a43b45f66e | B | no |
| dssvc.dll | Windows/System32/dssvc.dll | fb715aea80e5e567dcb774ed731d156229f50348ed13c315bebba1cba91d88e4 | B | no |
| vaultsvc.dll | Windows/System32/vaultsvc.dll | 25f4a680c7c1dca3c465c527b79e4c9eb0b53d8e2ab985d6a98f78b1afa0c075 | B | no |
| maintenanceservice.exe | bn-plugin-lab/work/bn-ext/binaries/maintenanceservice.exe_20.0.0.4833_5152384E1f000/maintenanceservice.exe | 52b0289555afc35481b01ca781a82b85a4416e00465db9ba92a5996f1d2d00e0 | negative | no |
| dmenrollengine.dll | Windows/System32/dmenrollengine.dll | 3b8caff45c120ea0067729640779daf9fd7b9d891d5f7bfa5ef390a62c3184db | negative | no |
| certprop.dll | Windows/System32/certprop.dll | 8f31bdd4587402d0b12bd0d5a1424681b1ad59d5e59d6260841154186ce1ca94 | negative | no |
| sysmain.dll | bn-plugin-lab/work/bn-ext/binaries/sysmain.dll_10.0.26100.10068_B4E1B284100000/sysmain.dll | 5315ab473e9669af1bf2b55e8977077dc6a6870842543f82e21cf0cdea312996 | negative | yes |
| ntoskrnl.exe | bn-plugin-lab/work/bn-ext/binaries/ntoskrnl.exe_10.0.14393.726_587857E7819000/ntoskrnl.exe | 02dc548918fc66c71d5a614f7a9753ce92db74465af2ef16ef0ac5d612e567aa | negative | no |
| acpi.pdb | bn-plugin-lab/work/bn-ext/binaries/acpi.sys_10.0.26100.9818_DA8CE24Ed6000/acpi.pdb | bbb13002266def73760449cc0ef3c1e1ca95b86f3c9fadcb5d5c64546662886d | negative | no |

Negatives: 0 rows from both versions on all 6 (acpi.pdb: format unknown, "not a PE file" warning, no exception).

### Route B

Facts (matched by sha256, 7/7 equal): spoolsv, AppXDeploymentServer, schedsvc, appidsvc, rpcrt4, netlogon, sysmain.
Not run on route B (no facts in `runs/factsB`): rpcss, MPSSVC, wkssvc, dnsrslvr, dssvc, vaultsvc, maintenanceservice,
dmenrollengine, certprop, ntoskrnl, acpi.pdb. The core reads bytes only, so route B = same core on the bytes the facts
hash; `oracle.py <pe> <facts>` gave keys identical to route A on all 7. Fidelity (both versions identical): every plugin
interface (uuid + VA) is a BN `rpc_interfaces` row with equal dispatch count (10/10, 3/3, 3/3, 1/1, 5/5, 1/1); rpcrt4
facts carry no `rpc_interfaces` (interface check not possible there); every handler VA is a BN function start
(202/202, 82/82, 32/32, 4/4, 5/5, 62/62, 5/5).

### Byte arbitration of rows outside the key (identical in both versions)

- MPSSVC types 200 (x3 interfaces, esz 20, high) and 1274 (x3, esz 4, medium): FC_BOGUS_ARRAY whose element is
  `4c` FC_EMBEDDED_COMPLEX -> `b1` FC_FORCED_BOGUS_STRUCT memory size 0x14 / 0x04 (bytes `b1 03 14 00`, `b1 01 04 00`).
  Correct rows; the oracle's msize has no 0xb1 case (oracle gap, same as set A). Counted right.
- MPSSVC type 1620 (x3): FC_BOGUS_ARRAY of `0d` FC_ENUM16; plugin element_size 2, key 4. FC_ENUM16 memory size is
  4 (wire 2): plugin wrong (3 rows, medium). `fmt.py` maps FC_ENUM16 to 2.
- Missed by both: rpcss 12 FC_BOGUS_ARRAY rows (e.g. 412f241e type 56, top-level conformance `29 00 10 00` from a
  parameter, element `4c` -> `b4` FC_USER_MARSHAL memory size 8). The array is reached directly from a parameter; only
  its element is a user_marshal type, so the README's "arrays inside those wire types" limit does not cover it.
  5 further rpcss rows are via_user_marshal (README limit; not required).

### Numbers (set B, 18 files)

| metric | RELEASED 1.0.2 | FIXED b99c764 |
| --- | --- | --- |
| rows | 1516 (1263 type-string scan rows, all dnsrslvr ba26f803) | 298 (0 scan rows) |
| right, all rows | 250 / 1516 (16.5%) [244 by key + 6 byte-verified] | 295 / 298 (99.0%) [289 by key + 6] |
| right, high severity | 151 / 410 (36.8%) [148 + 3] | 196 / 196 (100%) [193 + 3] |
| required places (key, not via_user_marshal) | 244 / 304 (80.3%) | 289 / 304 (95.1%) |
| documented cases (all key rows) | 244 / 309 (79.0%); smw 223/288, clb 12/12, om 9/9 | 289 / 309 (93.5%); smw 268/288, clb 12/12, om 9/9 |
| interfaces | 67 / 68 real (procedure counts equal 67/67); missing one is ntoskrnl client iface in PAGE (README: data sections only) | same |
| crash / hang / exception / truncated | 0 / 0 / 0 / 0; stats == len(findings) 18/18 | same |
| top 20 worth following up | 0 / 20 (all dnsrslvr scan rows, esz 61460-64256) | 10 / 20 |

With the 6 byte-verified extras added to the key denominators: FIXED required 295/310 (95.2%), documented 295/315
(93.7%); RELEASED 250/310 (80.6%), 250/315 (79.4%).

Top 20 (FIXED, plugin rank, global): all 20 are key rows (real size_is arrays, element 64 to 552). Parameter
direction read from the procedure format string (`scripts/top20dir.py`, `top20cnt.py`): 10 have a count the client
sets on the request ([in] array with [in] count: MPSSVC 2078/1966/2016, dnsrslvr 2548/2384; [out] array sized from an
[in] DWORD: spoolsv 3146/3744; [in] struct field: spoolsv 3604/4428, wkssvc 1464) and are worth a look; 10 have a
server-set count ([out] array sized by an [out] DWORD* via FC_DEREFERENCE, or a field of an [out]-only struct: rpcss
490, MPSSVC 4764/4874/960, wkssvc 2056/2146, dnsrslvr 386/284, netlogon 4390, vaultsvc 492). The plain-view comparison
from set A holds for the first 10. Exploitability was left unjudged.

### README / plugin.json on set B (FIXED; the same points hold for RELEASED)

- "a client-settable count" (size-multiply-wrap) and every row detail "times the client count": not true for at least
  87 of the 292 key-matched FIXED rows (80 size-multiply-wrap, 4 client-length-bound, 3 offset-mismatch) whose first
  reaching parameter is [out]-only and whose count is not an [in] parameter (`scripts/settable.py`; attribution uses the
  first reaching parameter, so this is an estimate). The oracle does not model direction, so these rows are still
  "right" against the key. UNTRUE.
- "for the conformant and varying arrays ... it reaches it reports": 12 rpcss arrays of FC_USER_MARSHAL elements are
  reached and not reported. UNTRUE.
- element_size of the 3 MPSSVC type 1620 rows (see byte arbitration above): UNTRUE in detail.
- Scan only when no procedure decodes; scan rows ranked after reached rows; pointer arrays count 8 bytes: TRUE on set B
  (dnsrslvr ba26f803 decodes 3 procedures and is no longer scanned; AppX 15, schedsvc 3, rpcss 12 pointer-array rows
  recovered). The scan path itself did not fire on set B in FIXED (not exercised).
- user_marshal limit, NDR64/client notes, data-section anchoring (ntoskrnl PAGE iface absent): TRUE.
- plugin.json range-check claim: same result as on set A.

### Known weak point

Measured on held-out set B with the RELEASED runs (ExportTask path, one process per file): (1) the type-string scan fired on a decoded interface (dnsrslvr ba26f803,
3 procedures decode in the oracle; warnings "4599 type(s) could not all be decoded"), 1263 of 1516 rows, 0 in the key,
and they take the whole top 20 of that file and of the global rank; (2) pointer-element arrays dropped (part of the 65
released misses: AppX 15, rpcss 12, schedsvc 3, others). FIXED removes both: 0 scan rows, 45 of the 65 released misses
recovered.

### Pass line (FIXED)

| criterion | result |
| --- | --- |
| >=95% right among highest severity | PASS 196/196 (193/196 = 98.5% by key alone) |
| >=85% right among all rows | PASS 295/298 (289/298 = 97.0% by key alone) |
| >=85% required places | PASS 289/304 (95.1%) |
| >=80% documented cases | PASS 289/309 (93.5%) |
| no crash/hang/silent cut/wrong count | PASS (no crash, hang, truncation or count mismatch; 12 rpcss arrays silently missed, counted under recall) |
| >=5 of top 20 worth following, beyond plain views | PASS 10/20 |
| README / plugin.json true on set B | FAIL ("client-settable count" for server-set counts; user_marshal-element arrays; FC_ENUM16 size) |

RELEASED fails all-rows, high-severity, documented (79.0% < 80%), required (80.3% < 85%), top 20 (0/20) and README.

Verdict: fixed (the measured weak points are gone on held-out data; FIXED passes every numeric criterion; it still
fails the README-truth line on three points that RELEASED shares, and FIXED is not yet tagged/released: plugin.json
still 1.0.2).

## Final record summary (2026-12-29)

This summary was written from the record above and the run, fix and decide outputs on disk. No new measurement was run
for it.

- Before numbers (set A, released version): "Answer-key match" and "Blind judgment from bytes".
- After numbers, set A (fixed version): not measured. Only the released version ran on set A.
- After numbers, set B (released and fixed versions): the "Set B decision" section, ending with the verdict under
  "Pass line (FIXED)".
- Files used: the two file tables list 12 (set A) and 18 (set B) distinct sha256 values.
- Fix applied: local commit b99c764 (2026-12-29), named FIXED in the set B section. That commit was folded into the
  published commit that adds this record, with its code unchanged. It changed README.md,
  ndr_count_invariant/core/analyze.py, core/fmt.py, core/model.py, plugin.json and
  tests/test_core_scan_and_pointer_arrays.py (220 insertions, 29 deletions).

Open items:
- After-fix numbers on set A.
- Route B on the files without facts (listed in both Route B sections).
- Root cause of the off-track type walk in set A defect 1.
- The fuzz part of the plugin.json range-check claim.
- The type-string scan path in FIXED, which set B did not exercise.
