# NDR Count-Invariant Checker

A Binary Ninja plugin that reads the Microsoft NDR (MIDL `-Oicf`) format strings embedded in Windows RPC
servers and flags the count and size safety invariants that the NDR unmarshalling bug class turns on.

The NDR engine marshals parameters by running two byte programs the MIDL compiler emits: the procedure
format string (`__MIDL_ProcFormatString`) and the type format string (`TypeFormatString`), reached through
the `RPC_SERVER_INTERFACE` to `MIDL_SERVER_INFO` to `MIDL_STUB_DESC` pointer chain. This plugin follows that
chain from the raw PE bytes, decodes the procedures and the type graph their parameters root (including the
pointees of structure members, pointer layouts and union arms), and for the conformant and varying arrays,
sized conformant strings and counted structures it reaches it reports where a count or length read from
the wire can drive an unsafe allocation or copy. It does not read parameter direction, so a count the
server sets (for example an `[out]` array sized by an `[out]` count) is reported the same way as one the
client sets (see Limitations). The core needs no Binary Ninja analysis: it parses
the PE file directly, so it also runs outside Binary Ninja, for example over a directory of PE files
through [bn-orchestrator-mcp](https://github.com/y637F9QQ2x/bn-orchestrator-mcp).

## What it checks

For each array or counted structure it reads the conformance correlation (the element count), the variance
correlation (the transmitted length) and the element size, then reports three invariants. A counted structure
and the array it embeds share one correlation, so the finding is reported once, on the array, and its detail
names the enclosing structure. A top-level correlation also names the procedure parameter it reads, for
example `(param 2)`.

- `offset-mismatch`: the allocation count and the transmitted length are driven by different
  wire fields (the allocation and the copy bound can disagree).
- `size-multiply-wrap`: `element_size` times a count read from the wire can overflow a 32-bit size
  computation.
- `client-length-bound`: a `length_is` value read from the wire is used as the transmitted-length copy
  bound.

"Wire field" means a field-driven correlation (a procedure parameter, a structure field or a pointer field);
the row details call it the client count, but whether the client or the server sets it is not checked.

Findings reached from a procedure parameter come first, ranked by severity and element size; findings of
the type-string scan (see Limitations) follow them. An array of pointers counts one pointer per element
(8 bytes in a 64-bit image, 4 in a 32-bit one). Each finding is evidence to review and needs manual
confirmation.

The checks target the NDR count/size unmarshalling bug class. Public examples are CVE-2012-1182 (an array
sized from a wire count while a different field is bounds-checked) and the `NdrConformantArrayUnmarshall`
family that allocates from a client-supplied conformance count. CVE-2022-26809 belongs to another class:
its public root cause lies in the RPC runtime transport and fragment-coalescing path, outside the MIDL
format strings, and the plugin does not detect it.

## Installation

Install from the Binary Ninja Extension Manager (Plugins > Manage Extensions), or clone this repository into
your user plugins folder:

- Linux: `~/.binaryninja/plugins/`
- macOS: `~/Library/Application Support/Binary Ninja/plugins/`
- Windows: `%APPDATA%\Binary Ninja\plugins\`

## Usage

The commands live under `Plugins > NDR Count-Invariant Checker`:

- `Plugins > NDR Count-Invariant Checker > Check NDR Invariants`: find the RPC/COM interfaces and show a
  report of the potential count/size invariant violations, without changing the view.
- `Plugins > NDR Count-Invariant Checker > Comment Interfaces`: annotate each located interface address with
  its finding count (one undo step).
- `Plugins > NDR Count-Invariant Checker > Export Findings...`: write the located interfaces and findings to
  a JSON file.

Each command runs in the background and can be cancelled from the status bar.

## Settings

Under `Settings > NDR Count-Invariant Checker`:

- `ndr_count_invariant.scanFallback` (Scan the type format string when procedures do not decode): when an
  interface's procedure format string cannot be decoded (no procedure of the interface decodes), scan its
  type format string for array and counted-struct records so the invariants still run. Default on.
- `ndr_count_invariant.showReport` (Show report): show a Markdown report after Check NDR Invariants and
  Comment Interfaces (Export Findings... writes its JSON file and shows no report). Default on.

## Limitations

- NDR20 (`-Oicf`) interfaces are decoded; NDR64 interfaces are detected from their transfer syntax and
  reported as not decoded, because Microsoft does not publicly document the NDR64 format tables.
- Interfaces are anchored on `RPC_SERVER_INTERFACE` / `RPC_CLIENT_INTERFACE` structures of the exact size
  (0x60 bytes in 64-bit images, 0x44 in 32-bit ones). An RPC client interface (no server dispatch table) is
  listed with a note and not analysed, since it is not a server-side unmarshalling surface. COM and WinRT
  proxy-stub interfaces (reached through `ProxyFileInfo`) are not located.
- The JSON export lists each interface's server routine addresses (`handlers`, one per procedure number, 0
  where unreadable) as preferred-base virtual addresses.
- The locator follows preferred-base virtual addresses as stored in the linked image. A binary whose
  relocations have already been applied at a different base is handled through the section table; an image
  with no interface signature in a data section yields no interfaces.
- The size-multiply-wrap check reports the attack surface (any client-settable count with a multi-byte
  element), not a proven overflow: a server may still bound the count at runtime.
- Correlation descriptors are read in the classic 4-byte layout, the 6-byte new-correlation layout, or the
  16-byte layout with a range (when the procedures also set the range-on-conformance flag), according to the
  procedure extension flags; a range is shown in the finding detail but does not suppress a finding.
- An interface none of whose procedures decode falls back to a best-effort scan of the type format string.
  The scan keeps only candidates whose alignment byte and correlation descriptors are well formed, reports
  them with parameter `-` (-1 in the JSON export) and a detail ending in "undecided, because the record was
  found by the type-string scan and no decoded procedure parameter reaches it", and ranks them after every
  reached finding: it cannot tell whether a candidate is a real record start or whether any procedure uses
  it. An interface whose procedures decode but take only base-type parameters reaches no type and is not
  scanned (one type format string serves every interface of a stub).
- Types reached only through a `[user_marshal]`, `[transmit_as]` or `[represent_as]` wire type are not
  followed, so arrays inside those wire types are not reported. An array reached directly from a
  parameter whose elements are `[user_marshal]` types is not reported either (measured: 12 such arrays in
  one Windows service DLL).
- Parameter direction is not modelled. In a measurement on Windows service DLLs, roughly 87 of 292 rows
  that matched an independent answer key had a count set by the server (an `[out]`-only parameter or
  field), which a client cannot choose; read the direction from the procedure before treating a row as
  client-controlled.
- `FC_ENUM16` elements are sized at their 2-byte wire size, although their memory size is 4, so the
  `element_size` of an array of `FC_ENUM16` is understated.
- Measured on 30 Windows PE files (x64 servers, plus negatives that include an x86 file and a non-PE
  file): after the type-string scan was limited to interfaces with no decodable procedure, 295 of 298
  rows on the held-out set were right and about half of its top 20 rows had a client-set count. Positive
  32-bit images have not been measured. In Binary Ninja the export path was run on one file
  (`srvsvc.dll`) with the same rows as the raw-byte core; the Comment Interfaces command was not run.
- A member, pointer-layout or union-arm description that cannot be decoded is noted as a warning; the types
  it would reach are not checked. Each finding is attributed to the first procedure and parameter that
  reached its type.
- When a view is longer than the 2 GiB read cap, only its first 2 GiB are analysed and the report warns how
  many bytes were left out.

## Prior art

Several tools decode NDR format strings. This plugin credits them and reimplements the decode from the
public documentation.

- [NtObjectManager / NtApiDotNet](https://github.com/googleprojectzero/sandbox-attacksurface-analysis-tools)
  by James Forshaw (Google Project Zero), Apache-2.0: parses the conformance and variance correlation
  descriptors to reconstruct `size_is`/`length_is` types and print IDL.
- [mIDA](https://github.com/tenable/mIDA) by Nicolas Pouvesle (Tenable), BSD 3-Clause: recreates IDL from
  NDR format strings in IDA.
- [VulnFanatic](https://github.com/Martyx00/VulnFanatic) by Martyx00: a Binary Ninja scanner for known C bug
  classes over MLIL/SSA.
- [RPC Investigator](https://github.com/trailofbits/RpcInvestigator) by Trail of Bits, Apache-2.0, and
  [RpcView](https://github.com/silverf0x/RpcView) by silverf0x, GPL-3.0: enumerate RPC interfaces and decode
  NDR to IDL or a fuzzing surface.

This plugin shares the format-string decode machinery with those projects but delivers a different artifact:
a ranked NDR count/size safety-invariant report. No code from these projects is used; this implementation
follows the public MS-RPC format-string documentation and the NDR engine references ([MS-RPCE], the
Microsoft Learn "Type Format Strings", "Arrays" and "Correlation Descriptors" pages, and the public SDK
`ndrtypes.h` format-character values). NDR64 is reported as detected-not-decoded because its format tables are
not publicly documented. This plugin is not affiliated with or endorsed by any of the projects above.

## Development

Run the tests the way CI does, under CPython 3.10 to 3.13:

```
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/ -v
python -m coverage report
```

Core line and branch coverage is held at 90 percent by `fail_under`. Opt-in environment variables (the tests
they enable are skipped when the variable is unset):

| Variable | Effect |
| --- | --- |
| `NDR_COUNT_INVARIANT_PERF` | Also assert the opt-in wall-clock bounds in the fuzz and scale tests. |
| `NDR_COUNT_INVARIANT_SAMPLES` | Directory of real Windows PE samples to analyse as an extra smoke test. |
| `BN_PYTHON_API` | Directory that contains `binaryninja/` to check the stand-in API against a real install. |

## License

Third-party notices: the release workflow is Vector 35's sample-plugin workflow, kept under
`.github/PROVENANCE.md`; the stand-in Binary Ninja API used by the tests is described under
`tests/fake_binaryninja/PROVENANCE.md`. Both record the upstream MIT license and that this project is not
affiliated with or endorsed by Vector 35.

MIT, see [LICENSE](LICENSE).
