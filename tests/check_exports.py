"""Check that a built bridge library exports the bridge API.

    python tests/check_exports.py [--exact] LIBRARY
    python tests/check_exports.py --imports LIBRARY   (PE: list imported DLLs)

The expected names are bridge/exports.map, the list every platform's export
control is generated from. Symbols are read with readelf (ELF), nm (Mach-O) or
directly from the file's export table (PE; NaiveProxy's Windows toolchain has
no llvm-readobj). Every API symbol must be exported; with --exact nothing else
may be.
"""
import argparse
from pathlib import Path
import struct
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


class Pe:
    """The export and import tables of a PE (Windows) image."""

    def __init__(self, path):
        self.data = Path(path).read_bytes()
        pe = self.u32(0x3C)
        if self.data[pe:pe + 4] != b"PE\0\0":
            raise SystemExit(f"{path}: no PE header")
        sections, optional_size = struct.unpack_from("<H12xH", self.data, pe + 6)
        optional = pe + 24
        magic = self.u16(optional)
        # Data directories: PE32+ (64-bit) and PE32 lay out the header differently.
        directories = optional + {0x20B: 112, 0x10B: 96}[magic]
        self.export_rva, self.import_rva = self.u32(directories), self.u32(directories + 8)
        table = optional + optional_size
        self.sections = [
            struct.unpack_from("<8xIIII", self.data, table + 40 * i)  # vsize, rva, rawsize, raw
            for i in range(sections)
        ]

    def u16(self, offset):
        return struct.unpack_from("<H", self.data, offset)[0]

    def u32(self, offset):
        return struct.unpack_from("<I", self.data, offset)[0]

    def offset(self, rva):
        for vsize, start, rawsize, raw in self.sections:
            if start <= rva < start + max(vsize, rawsize):
                return raw + rva - start
        raise SystemExit(f"RVA {rva:#x} is in no section")

    def string(self, rva):
        start = self.offset(rva)
        return self.data[start:self.data.index(b"\0", start)].decode("ascii")

    def exports(self):
        if not self.export_rva:
            return set()
        table = self.offset(self.export_rva)
        count, names = self.u32(table + 24), self.u32(table + 32)
        names = self.offset(names)
        return {self.string(self.u32(names + 4 * i)) for i in range(count)}

    def imports(self):
        found = []
        if self.import_rva:
            entry = self.offset(self.import_rva)
            while any(self.data[entry:entry + 20]):  # a zeroed entry ends the table
                found.append(self.string(self.u32(entry + 12)))
                entry += 20
        return found


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("library")
    parser.add_argument("--exact", action="store_true",
                        help="fail if anything besides the bridge API is exported")
    parser.add_argument("--imports", action="store_true",
                        help="PE only: print the imported DLLs, one per line, and stop")
    args = parser.parse_args()

    with open(args.library, "rb") as f:
        magic = f.read(4)
    if args.imports:
        if magic[:2] != b"MZ":
            raise SystemExit("--imports reads PE libraries only")
        print("\n".join(Pe(args.library).imports()))
        return
    if magic == b"\x7fELF":
        exports = elf_exports(args.library)
    elif magic in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        exports = macho_exports(args.library)
    elif magic[:2] == b"MZ":
        exports = Pe(args.library).exports()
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
