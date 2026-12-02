"""Add the bridge library target to a fresh NaiveProxy source checkout.

The library is built from a copy of the GN target of the `naive` executable, so
it gets exactly the network stack, flags and dependencies NaiveProxy ships
with. Only the library is built; the executable is not linked.
"""
from pathlib import Path
import shutil
import sys

TARGET = "chromium_net_bridge"
FILES = (
    ("bridge.cc", "cnb_bridge.cc"),
    ("bridge.h", "cnb_bridge.h"),
    ("exports.map", "cnb_bridge_exports.map"),
)


def install(source):
    here = Path(__file__).resolve().parent
    net = Path(source) / "net"
    tools = net / "tools/naive"
    build = net / "BUILD.gn"
    script = Path(source) / "build.sh"

    # Check every edit point before changing anything.
    existing = build.read_text()
    if f'shared_library("{TARGET}")' in existing:
        raise ValueError("bridge already installed")
    start = existing.index('executable("naive") {')
    end = existing.index("\n}", start) + 2
    target = existing[start:end]
    binary = '"tools/naive/naive_proxy_bin.cc"'
    if target.count(binary) != 1:
        raise ValueError("upstream NaiveProxy target changed")
    old_script = script.read_text()
    ninja = 'ninja -C "$out" naive'
    if old_script.count(ninja) != 1:
        raise ValueError("upstream Ninja target command changed")

    target = target.replace('executable("naive")', f'shared_library("{TARGET}")', 1)
    target = target.replace(binary, '"tools/naive/cnb_bridge.cc"')
    target = target.replace('    "//build/win:default_exe_manifest",\n', "")
    # ELF only: keep everything but the bridge API local. Mach-O and PE export
    # just what CNB_API marks.
    target = target[:-1] + '''
  if (is_linux || is_chromeos || is_android) {
    inputs = [ "tools/naive/cnb_bridge_exports.map" ]
    ldflags = [
      "-Wl,--version-script=" +
          rebase_path("tools/naive/cnb_bridge_exports.map", root_build_dir),
    ]
  }
}
'''
    for src, dest in FILES:
        shutil.copyfile(here / src, tools / dest)
    build.write_text(existing + "\n\n" + target)
    script.write_text(old_script.replace(ninja, f'ninja -C "$out" {TARGET}'))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} <naiveproxy/src>")
    install(sys.argv[1])
