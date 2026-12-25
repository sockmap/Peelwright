# Peelwright

See how a Windows binary was built, one layer at a time.

Peelwright is a static inspector for PE files (`.exe`, `.dll`, `.sys` and similar). It reads the file as plain data and never loads or runs it. Use it to check hardening flags, compare two builds, or stop a CI job when a binary misses a required protection.

It reports facts about the file. It does not say whether a file is malicious or safe.

## What it reads

- PE32 and PE32+ headers, sections, entropy, checksum and SHA-256
- Imports, delay imports, exports and forwarders
- Resources, version information and the manifest
- Relocations, TLS callbacks, debug directory and load configuration
- Rich header, .NET header, data after the last section, and the certificate table
- Readable ASCII and UTF-16 strings

## Checks

| Name | What it looks for |
| --- | --- |
| `aslr` | The image can move at load time |
| `high-entropy-aslr` | A 64-bit image can use the full address range |
| `dep` | The image is marked compatible with data execution prevention |
| `cfg` | Control Flow Guard flag, instrumented code and a call target table |
| `cet` | An x64 image is marked shadow stack compatible |
| `stack-cookies` | A security cookie exists and code refers to it |
| `safeseh` | A 32-bit x86 image lists its valid exception handlers |
| `wx-sections` | No section is both writable and executable |
| `signature` | An embedded signature is present. It is **not verified** |

Each failed check comes with the reason it matters and the build option that fixes it.

## Build

You need Windows, CMake 3.24 or later, and the Visual Studio 2022 C++ build tools. Run these in an "x64 Native Tools Command Prompt":

```
cmake --preset release
cmake --build --preset release
```

The tool is `build\release\peelwright.exe`. The build also produces a static library, and a DLL named `peelwright-1.dll`.

## Use

```
peelwright inspect app.exe
peelwright inspect app.exe --format json --output app.json --strings
peelwright inspect app.exe --policy baseline
peelwright scan build\bin --recursive --policy aslr,dep,cfg
peelwright compare old.exe new.exe --fail-on-regression
```

`--policy` takes `baseline`, `strict`, or check names separated by commas. `baseline` is every check except `cfg`, `cet` and `signature`. `strict` is all of them. A check that does not apply to a file never breaks a policy.

| Exit code | Meaning |
| --- | --- |
| 0 | Success |
| 1 | The policy is not met, or a check got worse with `--fail-on-regression` |
| 2 | Wrong usage |
| 3 | A file could not be read or is damaged |
| 4 | Internal error, or the output could not be written |

Example, using the sample program in `tests/fixtures` built with weak options:

```
> peelwright scan samples --policy baseline
  ASLR  HE    DEP   CFG   CET   GS    SEH   W^X   SIGN  CPU    File
  yes   -     yes   yes   -     yes   yes   yes   NO    x86    hardened32.exe
  yes   yes   yes   yes   yes   yes   -     yes   NO    x64    hardened64.exe
  yes   -     yes   -     -     -     -     yes   NO    x86    managed.dll
! NO    -     NO    NO    -     yes   NO    NO    NO    x86    weak32.exe
! NO    NO    NO    NO    NO    yes   -     NO    NO    x64    weak64.exe

5 inspected, 0 skipped, 0 failed to read
2 do not meet the policy (marked !)
```

```
> peelwright compare hardened64.exe weak64.exe
Before  hardened64.exe
After   weak64.exe

Hardening checks
  ~ aslr: pass -> fail
  ~ cet: pass -> fail
  ~ cfg: pass -> fail
  ~ dep: pass -> fail
  ~ high-entropy-aslr: pass -> fail
  ~ wx-sections: pass -> fail
...
```

## C library

The public interface is one header, `include/peelwright/peelwright.h`. Handles are opaque, and structs carry their size so fields can be added later. Define `PEELWRIGHT_SHARED` when you link to the DLL.

```c
pw_image *image = NULL;
pw_check check = {sizeof(check)};
if (pw_open_file("app.exe", &image) == PW_OK) {
    pw_get_check(image, PW_CHECK_CFG, &check);
    puts(check.detail);
    pw_close(image);
}
```

## Test

```
ctest --preset release

cmake --preset asan
cmake --build --preset asan
ctest --preset asan
```

The C tests parse a small DLL that is compiled during the build. They cut it at every byte offset, write six bad values over every offset, add overlapping sections and a resource loop, and run 60,000 repeatable random mutations. Each input ends right before an unreadable memory page, so reading one byte too far crashes the test.

The cross-checks compile more samples for x64 and x86, then compare results with `dumpbin` and the Python package `pefile`. They also read a few files from System32. Run them after the release build, in the same prompt:

```
python -m venv .venv
.venv\Scripts\python -m pip install -r tests\crosscheck\requirements.txt
.venv\Scripts\python -m pytest tests\crosscheck
```

## Limits

- Signatures are only detected. Nothing checks the signer, the hash or a Windows catalog.
- The stack cookie check cannot tell which functions are protected. Runtime library code also counts, so a program built with `/GS-` can still pass.
- Protections added by compilers other than MSVC may not be visible.
- `cet` applies to x64 only. Code for other processors inside a hybrid ARM64 image is not analysed separately.
- Text reports show import counts. Use JSON for the full lists.
- Files over 2 GB are refused. Very large tables are cut at fixed limits, and the report says so under "Structure notes".
- The tool and its tests build only with MSVC on Windows.

## License

MIT
