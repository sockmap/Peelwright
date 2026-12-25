import json
import os
import re
import subprocess
from pathlib import Path

import pefile
import pytest

ROOT = Path(__file__).resolve().parents[2]
TOOL = Path(os.environ.get("PEELWRIGHT", ROOT / "build" / "release" / "peelwright.exe"))
FIXTURES = ROOT / "tests" / "fixtures"
SYSTEM = Path(os.environ["SystemRoot"]) / "System32"
SYSTEM_SAMPLE = ["kernel32.dll", "ntdll.dll", "user32.dll", "notepad.exe", "shell32.dll", "drivers/tcpip.sys", "ws2_32.dll"]

HARDENED = "/O2 /GS /guard:cf /link /DYNAMICBASE /NXCOMPAT /guard:cf"
WEAK = "/O2 /DWRITABLE_CODE /link /DYNAMICBASE:NO /NXCOMPAT:NO /FIXED /SECTION:.hot,ERW"
BUILDS = {
    "hardened64": ("x64", HARDENED + " /HIGHENTROPYVA /CETCOMPAT"),
    "weak64": ("x64", WEAK + " /HIGHENTROPYVA:NO"),
    "hardened32": ("x86", HARDENED + " /SAFESEH"),
    "weak32": ("x86", WEAK + " /SAFESEH:NO"),
}


def run(*arguments):
    return subprocess.run([TOOL, *map(str, arguments)], capture_output=True, timeout=120)


def inspect(path):
    result = run("inspect", path, "--format", "json")
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout.decode("utf-8"))


def statuses(report):
    return {check["id"]: check["status"] for check in report["checks"]}


@pytest.fixture(scope="session")
def built(tmp_path_factory):
    folder = tmp_path_factory.mktemp("built")
    script = Path(os.environ["VSINSTALLDIR"]) / "VC" / "Auxiliary" / "Build" / "vcvarsall.bat"
    lines = ["@echo off"]
    for name, (architecture, flags) in BUILDS.items():
        lines.append("setlocal")
        lines.append(f'call "{script}" {architecture} >nul || exit /b 1')
        lines.append(f'cl /nologo /W4 /WX "{FIXTURES / "program.c"}" /Fo{name}.obj /Fe{name}.exe {flags} || exit /b 1')
        lines.append("endlocal")
    (folder / "library.cs").write_text("public class Sample { public int Value() { return 7; } }")
    compiler = Path(os.environ["SystemRoot"]) / "Microsoft.NET" / "Framework64" / "v4.0.30319" / "csc.exe"
    lines.append(f'"{compiler}" /nologo /target:library /out:managed.dll library.cs || exit /b 1')
    (folder / "build.cmd").write_text("\r\n".join(lines))
    result = subprocess.run(["cmd", "/c", str(folder / "build.cmd")], cwd=folder, capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
    (folder / "small.dll").write_bytes((TOOL.parent / "tests" / "small.dll").read_bytes())
    return folder


def text(value):
    return value.decode("latin-1") if value is not None else None


def pe_imports(image, attribute):
    return [
        (text(library.dll), [(None, entry.ordinal) if entry.import_by_ordinal else (text(entry.name), None) for entry in library.imports])
        for library in getattr(image, attribute, [])
    ]


def tool_imports(report, delayed):
    return [
        (library["library"], [(entry["name"], entry.get("ordinal")) for entry in library["functions"]])
        for library in report["imports"]
        if library["delayed"] == delayed
    ]


def compare_with_pefile(path):
    report = inspect(path)
    image = pefile.PE(str(path))
    headers = report["headers"]
    optional = image.OPTIONAL_HEADER
    assert headers["entryPoint"] == optional.AddressOfEntryPoint
    assert int(headers["imageBase"], 16) == optional.ImageBase
    assert headers["dllCharacteristicsValue"] == optional.DllCharacteristics
    assert headers["characteristicsValue"] == image.FILE_HEADER.Characteristics
    assert headers["timestamp"] == image.FILE_HEADER.TimeDateStamp
    assert headers["computedChecksum"] == image.generate_checksum()
    assert len(report["sections"]) == len(image.sections)
    for ours, theirs in zip(report["sections"], image.sections):
        assert ours["name"] == text(theirs.Name.rstrip(b"\0"))
        assert ours["rawOffset"] == theirs.PointerToRawData
        assert ours["characteristicsValue"] == theirs.Characteristics
        if ours["entropy"] is not None:
            assert ours["entropy"] == pytest.approx(theirs.get_entropy(), abs=0.001)
    assert tool_imports(report, False) == pe_imports(image, "DIRECTORY_ENTRY_IMPORT")
    assert tool_imports(report, True) == pe_imports(image, "DIRECTORY_ENTRY_DELAY_IMPORT")
    theirs = image.DIRECTORY_ENTRY_EXPORT.symbols if hasattr(image, "DIRECTORY_ENTRY_EXPORT") else []
    assert {(e["ordinal"], e["name"], e["address"], e["forwarder"]) for e in report["exports"]["entries"]} == {
        (e.ordinal, text(e.name), e.address, text(e.forwarder)) for e in theirs
    }
    leaves = []
    for kind in getattr(getattr(image, "DIRECTORY_ENTRY_RESOURCE", None), "entries", []):
        for name in kind.directory.entries:
            leaves += [(leaf.data.struct.OffsetToData, leaf.data.struct.Size) for leaf in name.directory.entries]
    assert [(r["address"], r["size"]) for r in report["resources"]] == leaves
    blocks = getattr(image, "DIRECTORY_ENTRY_BASERELOC", [])
    assert (report["relocations"] or {"blocks": 0})["blocks"] == len(blocks)
    assert (report["relocations"] or {"entries": 0})["entries"] == sum(len(block.entries) for block in blocks)
    debug = getattr(image, "DIRECTORY_ENTRY_DEBUG", [])
    assert [(d["typeValue"], d["rawOffset"]) for d in report["debug"]] == [(d.struct.Type, d.struct.PointerToRawData) for d in debug]
    if hasattr(image, "DIRECTORY_ENTRY_LOAD_CONFIG"):
        config = image.DIRECTORY_ENTRY_LOAD_CONFIG.struct
        assert int(report["loadConfig"]["securityCookie"], 16) == config.SecurityCookie
        assert report["loadConfig"]["guardFlagsValue"] == (getattr(config, "GuardFlags", 0) or 0)
    callbacks = len(report["tls"]["callbacks"]) if report["tls"] else 0
    assert (report["tls"] is not None) == hasattr(image, "DIRECTORY_ENTRY_TLS")
    if image.RICH_HEADER:
        values = image.RICH_HEADER.values
        assert [((e["product"] << 16) | e["build"], e["count"]) for e in report["rich"]["entries"]] == list(zip(values[::2], values[1::2]))
        assert report["rich"]["checksumValid"]
    image.close()
    return report, callbacks


@pytest.mark.parametrize("name", [*[f"{build}.exe" for build in BUILDS], "managed.dll", "small.dll"])
def test_built_files_match_pefile(built, name):
    report, callbacks = compare_with_pefile(built / name)
    assert report["notes"] == []
    if name == "small.dll":
        assert callbacks == 1
        assert report["version"]["fileVersion"] == "1.2.3.4"
        assert report["version"]["productVersion"] == "5.6.7.8"
        assert {"key": "CompanyName", "value": "Example Works"} in report["version"]["strings"]


@pytest.mark.parametrize("name", SYSTEM_SAMPLE)
def test_system_files_match_pefile(name):
    compare_with_pefile(SYSTEM / name)


def test_checks_follow_build_flags(built):
    hardened = statuses(inspect(built / "hardened64.exe"))
    assert hardened.pop("signature") == "fail"
    assert hardened.pop("safeseh") == "not_applicable"
    assert set(hardened.values()) == {"pass"}
    weak = statuses(inspect(built / "weak64.exe"))
    for check in ["aslr", "high-entropy-aslr", "dep", "cfg", "cet", "wx-sections"]:
        assert weak[check] == "fail", check
    hardened = statuses(inspect(built / "hardened32.exe"))
    assert [hardened[c] for c in ["aslr", "dep", "cfg", "stack-cookies", "safeseh"]] == ["pass"] * 5
    assert [hardened[c] for c in ["cet", "high-entropy-aslr"]] == ["not_applicable"] * 2
    weak = statuses(inspect(built / "weak32.exe"))
    assert [weak[c] for c in ["aslr", "dep", "cfg", "safeseh", "wx-sections"]] == ["fail"] * 5
    managed = statuses(inspect(built / "managed.dll"))
    assert [managed[c] for c in ["cfg", "stack-cookies"]] == ["not_applicable"] * 2


def dumpbin(path, *options):
    result = subprocess.run(["dumpbin", "/nologo", *options, str(path)], capture_output=True, text=True, errors="replace")
    assert result.returncode == 0
    return result.stdout


def compare_with_dumpbin(path):
    checks = statuses(inspect(path))
    headers = dumpbin(path, "/headers")
    assert (checks["dep"] == "pass") == ("NX compatible" in headers)
    if checks["high-entropy-aslr"] != "not_applicable":
        assert (checks["high-entropy-aslr"] == "pass") == ("High Entropy Virtual Addresses" in headers)
    assert (checks["aslr"] == "pass") == ("Dynamic base" in headers and "Relocations stripped" not in headers)
    if checks["cet"] != "not_applicable":
        assert (checks["cet"] == "pass") == ("CET compatible" in headers)
    if checks["cfg"] != "not_applicable":
        guarded = "Control Flow Guard" in headers and "CF instrumented" in dumpbin(path, "/loadconfig")
        assert (checks["cfg"] == "pass") == guarded


@pytest.mark.parametrize("name", [*[f"{build}.exe" for build in BUILDS], "managed.dll", "small.dll"])
def test_built_files_match_dumpbin(built, name):
    compare_with_dumpbin(built / name)


@pytest.mark.parametrize("name", SYSTEM_SAMPLE)
def test_system_files_match_dumpbin(name):
    compare_with_dumpbin(SYSTEM / name)


def test_policy_exit_codes(built, tmp_path):
    good, bad = built / "hardened64.exe", built / "weak64.exe"
    assert run("inspect", good, "--policy", "baseline").returncode == 0
    assert run("inspect", bad, "--policy", "baseline").returncode == 1
    assert run("inspect", bad).returncode == 0
    assert run("inspect", good, "--policy", "nonsense").returncode == 2
    assert run("inspect").returncode == 2
    assert run("inspect", tmp_path / "missing.exe").returncode == 3
    damaged = tmp_path / "damaged.exe"
    damaged.write_bytes(good.read_bytes()[:300])
    assert run("inspect", damaged).returncode == 3
    assert run("version").returncode == 0


def test_output_never_replaces_an_executable(built, tmp_path):
    target = tmp_path / "copy.exe"
    target.write_bytes((built / "small.dll").read_bytes())
    before = target.read_bytes()
    assert run("inspect", target, "--output", target).returncode == 4
    assert target.read_bytes() == before
    report = tmp_path / "report.json"
    assert run("inspect", target, "--format", "json", "--output", report).returncode == 0
    assert json.loads(report.read_text("utf-8"))["kind"] == "file"


def test_comparison(built):
    good, bad = built / "hardened64.exe", built / "weak64.exe"
    result = run("compare", good, bad, "--format", "json", "--fail-on-regression")
    assert result.returncode == 1
    report = json.loads(result.stdout)
    assert {"aslr", "dep", "cfg", "cet", "wx-sections"} <= set(report["regressions"])
    sections = next(c for c in report["categories"] if c["id"] == "sections")["differences"]
    assert any(d["key"] == ".hot" and d["before"] is None for d in sections)
    assert run("compare", bad, good, "--fail-on-regression").returncode == 0
    same = run("compare", good, good, "--fail-on-regression")
    assert same.returncode == 0 and b"No differences found." in same.stdout


def test_folder_scan(built, tmp_path):
    inner = tmp_path / "inner \u00e9"
    inner.mkdir()
    (tmp_path / "good.exe").write_bytes((built / "hardened64.exe").read_bytes())
    (inner / "bad.dll").write_bytes((built / "weak64.exe").read_bytes())
    (tmp_path / "notes.exe").write_text("plain text")
    flat = run("scan", tmp_path, "--format", "json", "--policy", "baseline")
    assert flat.returncode == 0
    assert json.loads(flat.stdout)["totals"] == {"inspected": 1, "violating": 0, "skipped": 1, "failed": 0}
    deep = run("scan", tmp_path, "--recursive", "--format", "json", "--policy", "baseline")
    report = json.loads(deep.stdout.decode("utf-8"))
    assert deep.returncode == 1
    assert [f["path"] for f in report["files"]] == ["good.exe", "inner \u00e9\\bad.dll"]
    assert report["files"][1]["policy"]["satisfied"] is False


def test_strings(built):
    result = run("inspect", built / "small.dll", "--strings")
    lines = result.stdout.decode("utf-8")
    assert re.search(r"ascii\s+url\s+https://example\.com/data", lines)
    assert re.search(r"utf-16\s+text\s+wide sample text", lines)
