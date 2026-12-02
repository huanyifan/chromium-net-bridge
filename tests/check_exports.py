"""Check that a built bridge library exports the bridge API.

    python tests/check_exports.py [--exact] [--readobj PATH] LIBRARY

The expected names are bridge/exports.map, the list every platform's export
control is generated from. Symbols are read with readelf (ELF), nm (Mach-O) or
llvm-readobj (PE, path given with --readobj). Every API symbol must be
exported; with --exact nothing else may be.
"""
import argparse
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "bridge"))
from install_bridge import exported_symbols  # noqa: E402


def run(*command):
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout


def elf_exports(lib):
    names = set()
    for line in run("readelf", "-W", "--dyn-syms", lib).splitlines():
        fields = line.split()
        # Num: Value Size Type Bind Vis Ndx Name
        if len(fields) < 8 or not fields[0].rstrip(":").isdigit():
            continue
        _, _, _, kind, bind, vis, ndx, name = fields[:8]
        if (ndx != "UND" and kind != "SECTION" and bind in ("GLOBAL", "WEAK")
                and vis in ("DEFAULT", "PROTECTED")):
            names.add(name.split("@")[0])
    return names


def macho_exports(lib):
    # Defined external symbols; C names carry a leading underscore.
    names = set()
    for line in run("nm", "-g", "-U", lib).splitlines():
        if line.strip() and not line.endswith(":"):
            name = line.split()[-1]
            names.add(name[1:] if name.startswith("_") else name)
    return names


def pe_exports(lib, readobj):
    if not readobj:
        raise SystemExit("--readobj is required for a PE library")
    text = run(readobj, "--coff-exports", lib)
    return set(re.findall(r"^\s*Name:\s*(\S+)\s*$", text, re.M))


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("library")
    parser.add_argument("--exact", action="store_true",
                        help="fail if anything besides the bridge API is exported")
    parser.add_argument("--readobj", help="llvm-readobj, for PE libraries")
    args = parser.parse_args()

    with open(args.library, "rb") as f:
        magic = f.read(4)
    if magic == b"\x7fELF":
        exports = elf_exports(args.library)
    elif magic in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        exports = macho_exports(args.library)
    elif magic[:2] == b"MZ":
        exports = pe_exports(args.library, args.readobj)
    else:
        raise SystemExit(f"{args.library}: not an ELF, Mach-O or PE library")

    expected = set(exported_symbols())
    missing = sorted(expected - exports)
    extra = sorted(exports - expected)
    print(f"{len(exports)} exported symbols; {len(expected) - len(missing)}/{len(expected)} "
          "bridge API symbols present")
    if extra:
        shown = ", ".join(extra[:20]) + (" ..." if len(extra) > 20 else "")
        print(f"{'FAIL' if args.exact else 'note'}: {len(extra)} other exports: {shown}")
    if missing:
        print(f"FAIL: missing exports: {', '.join(missing)}")
    if missing or (args.exact and extra):
        sys.exit(1)
    print("exports OK")


if __name__ == "__main__":
    main()
