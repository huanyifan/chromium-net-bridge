"""Add the bridge library target to a fresh NaiveProxy source checkout.

The library is built from a copy of the GN target of the `naive` executable, so
it gets exactly the network stack, flags and dependencies NaiveProxy ships
with. Only the library is built; the executable is not linked.

Every edit is checked against the upstream text first (each must match exactly
the expected number of times); nothing is written unless all of them do.
"""
from pathlib import Path
import re
import sys

TARGET = "chromium_net_bridge"
HERE = Path(__file__).resolve().parent
EXPORTS_MAP = "cnb_bridge_exports.map"
EXPORTS_LIST = "cnb_bridge_exports.list"
FILES = (
    ("bridge.cc", "cnb_bridge.cc"),
    ("bridge.h", "cnb_bridge.h"),
    ("exports.map", EXPORTS_MAP),
)
EXPECTED_EXPORTS = 14


def exported_symbols(here=HERE):
    """The library's exports: bridge/exports.map, checked against bridge.h.

    The one list every platform's export control is generated from.
    """
    text = (here / "exports.map").read_text()
    match = re.search(r"global:(.*?)local:", text, re.S)
    if not match:
        raise ValueError("exports.map: no global: ... local: section")
    symbols = [s.strip() for s in match.group(1).split(";") if s.strip()]
    if len(symbols) != EXPECTED_EXPORTS or len(set(symbols)) != len(symbols):
        raise ValueError(f"exports.map: expected {EXPECTED_EXPORTS} distinct symbols, "
                         f"got {symbols}")
    for symbol in symbols:
        if not re.fullmatch(r"(cnb|trojan_net)_[a-z_]+", symbol):
            raise ValueError(f"exports.map: unexpected symbol {symbol!r}")
    header = (here / "bridge.h").read_text()
    declared = set(re.findall(r"CNB_API\s[^;(]*?\b((?:cnb|trojan_net)_\w+)\s*\(", header))
    if declared != set(symbols):
        raise ValueError(f"exports.map and bridge.h differ: "
                         f"{sorted(declared.symmetric_difference(symbols))}")
    return symbols


def edit(text, edits, what):
    """Apply (old, new, count) replacements in order, each matching `count` times."""
    for old, new, count in edits:
        found = text.count(old)
        if found != count:
            raise ValueError(f"{what}: expected {count} of {old!r}, found {found}; "
                             "upstream NaiveProxy changed")
        text = text.replace(old, new)
    return text


def install(source):
    source = Path(source)
    net = source / "net"
    tools = net / "tools/naive"
    build = net / "BUILD.gn"
    script = source / "build.sh"

    # Read and check everything before changing anything.
    symbols = exported_symbols()
    contents = {dest: (HERE / src).read_bytes() for src, dest in FILES}
    # Mach-O: ld64 takes the C names with their leading underscore.
    contents[EXPORTS_LIST] = "".join(f"_{s}\n" for s in symbols).encode()
    if not tools.is_dir():
        raise ValueError(f"{tools} not found")
    for dest in contents:
        if (tools / dest).exists():
            raise ValueError(f"{tools / dest} already exists; bridge already installed?")

    existing = build.read_text()
    if f'shared_library("{TARGET}")' in existing:
        raise ValueError("bridge already installed")
    header = 'executable("naive") {'
    if existing.count(header) != 1:
        raise ValueError(f"BUILD.gn: expected one {header!r}; upstream NaiveProxy changed")
    start = existing.index(header)
    end = existing.index("\n}", start) + 2
    target = edit(existing[start:end], (
        ('executable("naive")', f'shared_library("{TARGET}")', 1),
        ('"tools/naive/naive_proxy_bin.cc"', '"tools/naive/cnb_bridge.cc"', 1),
        # An executable's manifest; a DLL has none.
        ('    "//build/win:default_exe_manifest",\n', "", 1),
        ("ldflags", "ldflags", 0),
        ("inputs", "inputs", 0),
    ), "BUILD.gn naive target")
    if not target.endswith("\n}"):
        raise ValueError("BUILD.gn: naive target does not end with a closing brace")
    # Export nothing but the bridge API: a version script for ELF, an exported
    # symbols list for Mach-O. PE exports just what CNB_API marks dllexport.
    target = target[:-2] + f'''
  if (is_linux || is_chromeos || is_android) {{
    inputs = [ "tools/naive/{EXPORTS_MAP}" ]
    ldflags = [
      "-Wl,--version-script=" +
          rebase_path("tools/naive/{EXPORTS_MAP}", root_build_dir),
    ]
  }}
  if (is_apple) {{
    inputs = [ "tools/naive/{EXPORTS_LIST}" ]
    ldflags = [
      "-Wl,-exported_symbols_list," +
          rebase_path("tools/naive/{EXPORTS_LIST}", root_build_dir),
    ]
  }}
}}
'''
    new_script = edit(script.read_text(), (
        ('ninja -C "$out" naive\n', f'ninja -C "$out" {TARGET}\n', 1),
    ), "build.sh")

    for dest, data in contents.items():
        (tools / dest).write_bytes(data)
    build.write_text(existing + "\n\n" + target)
    script.write_text(new_script)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} <naiveproxy/src>")
    install(sys.argv[1])
