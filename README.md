# NDR Count-Invariant Checker

A Binary Ninja plugin that reads the Microsoft NDR (MIDL `-Oicf`) format strings embedded in Windows RPC,
DCOM and WinRT servers and flags the count and size safety invariants that the NDR unmarshalling bug class
turns on.

The NDR engine marshals parameters by running two byte programs the MIDL compiler emits: the procedure
format string (`__MIDL_ProcFormatString`) and the type format string (`TypeFormatString`), reached through
the `RPC_SERVER_INTERFACE` to `MIDL_SERVER_INFO` to `MIDL_STUB_DESC` pointer chain. This plugin follows that
chain from the raw PE bytes, decodes the procedures and the type graph their parameters root, and for every
conformant or varying array and every conformant or complex structure it reports where an attacker-settable
count or length can drive an unsafe allocation or copy. The core needs no Binary Ninja analysis: it parses
the PE file directly, so it can also run over a whole directory of binaries from the orchestrator.

## What it checks

For each array or counted structure it reads the conformance correlation (the element count), the variance
correlation (the transmitted length) and the element size, then reports three invariants:

- **offset-mismatch**: the allocation count and the transmitted length are driven by different
  client-settable fields (the allocation and the copy bound can disagree).
- **size-multiply-wrap**: `element_size` times a client-settable count can overflow a 32-bit size
  computation.
- **client-length-bound**: a client-settable `length_is` value is used as the transmitted-length copy
  bound.

A flag is evidence to review, not proof of a bug. This is the broad NDR count/size unmarshalling bug class;
accurate public representatives include CVE-2012-1182 (an array sized from a wire count while a different
field is bounds-checked) and the `NdrConformantArrayUnmarshall` family that allocates from a client-supplied
conformance count. CVE-2022-26809 is cited only as motivating context for NDR memory safety: its public root
cause is in the RPC runtime transport and fragment-coalescing path, not in these MIDL format strings, so this
plugin does not claim to detect it.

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
  interface's procedure format string cannot be decoded, scan its type format string for array and
  counted-struct records so the invariants still run. Default on.
- `ndr_count_invariant.showReport` (Show report): show a Markdown report after a command. Default on.

## Limitations

- NDR20 (`-Oicf`) interfaces are decoded; NDR64 interfaces are detected from their transfer syntax and
  reported as not decoded, because Microsoft does not publicly document the NDR64 format tables.
- The locator follows preferred-base virtual addresses as stored in the linked image. A binary whose
  relocations have already been applied at a different base is handled through the section table; an image
  with no interface signature in a data section yields no interfaces.
- The size-multiply-wrap check reports the attack surface (any client-settable count with a multi-byte
  element), not a proven overflow: a server may still bound the count at runtime. Findings are ranked by
  severity and element size.
- Correlation descriptors are read in the classic 4-byte layout or the 6-byte new-correlation layout
  according to the procedure extension flags; a stripped interface whose procedures do not decode falls back
  to a best-effort scan of the type format string.

## Prior art

Several tools decode NDR format strings; none of them, as far as public releases show, asserts a
memory-safety invariant over the decoded descriptors. This plugin credits them and reimplements the decode
from the public documentation.

- [NtObjectManager / NtApiDotNet](https://github.com/googleprojectzero/sandbox-attacksurface-analysis-tools)
  by James Forshaw (Google Project Zero), Apache-2.0: parses the conformance and variance correlation
  descriptors to reconstruct `size_is`/`length_is` types and print IDL. It reconstructs types; it does not
  report a count/size overflow or offset-mismatch invariant, and it is Windows and .NET only.
- [mIDA](https://github.com/tenable/mIDA) by Nicolas Pouvesle (Tenable), BSD 3-Clause: recreates IDL from
  NDR format strings in IDA. Decode only, no invariant verdict.
- [VulnFanatic](https://github.com/Martyx00/VulnFanatic) by Martyx00: a Binary Ninja scanner for known C bug
  classes over MLIL/SSA. It is not NDR-aware and does not parse MIDL format strings.
- [RPC Investigator](https://github.com/trailofbits/RpcInvestigator) by Trail of Bits, Apache-2.0, and
  [RpcView](https://github.com/silverf0x/RpcView) by silverf0x, GPL-3.0: enumerate RPC interfaces and decode
  NDR to IDL or a fuzzing surface, without a count/size invariant verdict.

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

Core line and branch coverage is held at 90 percent by `fail_under`. Optional, opt-in environment variables
(skipped by default):

| Variable | Effect |
| --- | --- |
| `NDR_COUNT_INVARIANT_PERF` | Also assert the opt-in wall-clock bounds in the fuzz and scale tests. |
| `NDR_COUNT_INVARIANT_SAMPLES` | Directory of real Windows PE samples to analyse as an extra smoke test. |
| `BN_PYTHON_API` | Directory that contains `binaryninja/` to check the fake API against a real install. |

## License

Third-party notices: the release workflow is Vector 35's sample-plugin workflow, kept under
`.github/PROVENANCE.md`; the offline Binary Ninja API stub used by the tests is described under
`tests/fake_binaryninja/PROVENANCE.md`. Both record the upstream MIT license and that this project is not
affiliated with or endorsed by Vector 35.

MIT, see [LICENSE](LICENSE).
