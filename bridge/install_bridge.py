"""Add the bridge library target to a fresh NaiveProxy source checkout.

The library is built from the same GN target as the `naive` executable, so it
gets exactly the network stack, flags and dependencies NaiveProxy ships with.
"""
from pathlib import Path
import shutil
import sys


def install(source):
    here = Path(__file__).resolve().parent
    net = Path(source) / "net"
    tools = net / "tools/naive"
    build = net / "BUILD.gn"
    existing = build.read_text()
    start = existing.index('executable("naive") {')
    end = existing.index("\n}", start) + 2
    target = existing[start:end]
    binary = '"tools/naive/naive_proxy_bin.cc"'
    if target.count(binary) != 1:
        raise ValueError("upstream NaiveProxy target changed")
    target = target.replace('executable("naive")', 'shared_library("trojan_chromium")', 1)
    target = target.replace(binary, '"tools/naive/trojan_bridge.cc"')
    target = target.replace('    "//build/win:default_exe_manifest",\n', '')
    # ELF only: keep everything but the bridge API local. Mach-O and PE export
    # just what TROJAN_NET_API marks.
    target = target[:-1] + '''
  if (is_linux || is_chromeos || is_android) {
    inputs = [ "tools/naive/trojan_bridge_exports.map" ]
    ldflags = [
      "-Wl,--version-script=" +
          rebase_path("tools/naive/trojan_bridge_exports.map", root_build_dir),
    ]
  }
}
'''
    if 'shared_library("trojan_chromium")' in existing:
        raise ValueError("bridge already installed")
    for src, dest in (
        ("bridge.cc", "trojan_bridge.cc"),
        ("bridge.h", "trojan_bridge.h"),
        ("exports.map", "trojan_bridge_exports.map"),
    ):
        shutil.copyfile(here / src, tools / dest)
    build.write_text(existing + "\n\n" + target)
    script = Path(source) / "build.sh"
    old = script.read_text()
    line = 'ninja -C "$out" naive'
    if old.count(line) != 1:
        raise ValueError("upstream Ninja target command changed")
    script.write_text(old.replace(line, line + " trojan_chromium"))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} <naiveproxy/src>")
    install(sys.argv[1])
