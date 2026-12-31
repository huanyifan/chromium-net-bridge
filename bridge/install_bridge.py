"""Add the bridge library targets to a fresh NaiveProxy source checkout.

The two libraries share the sources and dependencies of the upstream naive
target. A small executable verifies that the static archive can be linked.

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
EXPORTS_DEF = "cnb_bridge_exports.def"
EXPECTED_EXPORTS = 16
# QUICHE flags bridge.cc sets by name for cnb_set_option("quic_congestion_control").
# SetQuicFlagByName ignores unknown names, so a renamed flag would silently
# leave CUBIC in place; refuse to install into such a tree instead.
QUICHE_FLAGS_LIST = "net/third_party/quiche/src/quiche/common/quiche_feature_flags_list.h"
QUICHE_FLAGS = (
    "quiche_reloadable_flag_quic_default_to_bbr",
    "quiche_reloadable_flag_quic_default_to_bbr_v2",
)
BBR2 = "net/third_party/quiche/src/quiche/quic/core/congestion_control/bbr2_sender.cc"
# What bridge.cc looks up by name to see how much receive window an HTTP/2
# connection has left; without it, one that has none would still get tunnels.
SPDY_SESSION = "net/spdy/spdy_session.cc"
SPDY_WINDOW = '.Set("recv_window_size", session_recv_window_size_)'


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


def check_quiche_flags(source):
    """Each flag bridge.cc sets by name is declared once in the source tree."""
    path = Path(source) / QUICHE_FLAGS_LIST
    if not path.is_file():
        raise ValueError(f"{path} not found; upstream QUICHE changed")
    text = path.read_text()
    for flag in QUICHE_FLAGS:
        found = len(re.findall(rf"QUICHE_FLAG\(\s*bool,\s*{flag},", text))
        if found != 1:
            raise ValueError(f"{QUICHE_FLAGS_LIST}: expected one bool flag {flag}, "
                             f"found {found}; upstream QUICHE changed")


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
    check_quiche_flags(source)
    edit((source / SPDY_SESSION).read_text(), ((SPDY_WINDOW, SPDY_WINDOW, 1),), SPDY_SESSION)
    contents ={dest: (HERE / src).read_bytes() for src, dest in FILES}
    # Mach-O: ld64 takes the C names with their leading underscore.
    contents[EXPORTS_LIST] = "".join(f"_{s}\n" for s in symbols).encode()
    contents[EXPORTS_DEF] = ("EXPORTS\n" + "\n".join(symbols) + "\n").encode()
    contents["cnb_static_smoke.c"] = (HERE.parent / "tests/static_smoke.c").read_bytes()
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
        ('executable("naive")', f'source_set("{TARGET}_objects")', 1),
        ('"tools/naive/naive_proxy_bin.cc"', '"tools/naive/cnb_bridge.cc"', 1),
        # An executable's manifest; a DLL has none.
        ('    "//build/win:default_exe_manifest",\n', "", 1),
        ("ldflags", "ldflags", 0),
        ("inputs", "inputs", 0),
    ), "BUILD.gn naive target")
    target += f'''

static_library("{TARGET}_static") {{
  output_dir = root_out_dir
  complete_static_lib = true
  configs -= [ "//build/config/compiler:thin_archive" ]
  # Include the C++ runtime that Chromium normally adds only at the final link.
  deps = [ ":{TARGET}_objects", "//build/config:executable_deps" ]
}}

executable("cnb_static_smoke") {{
  no_default_deps = true
  sources = [ "tools/naive/cnb_static_smoke.c" ]
  defines = [ "CNB_STATIC" ]
  deps = [ ":{TARGET}_static" ]
}}

shared_library("{TARGET}") {{
  deps = [ ":{TARGET}_objects" ]
  if (is_win) {{
    inputs = [ "tools/naive/{EXPORTS_DEF}" ]
    ldflags = [ "/DEF:" + rebase_path("tools/naive/{EXPORTS_DEF}", root_build_dir) ]
  }}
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
        ('ninja -C "$out" naive\n', f'ninja -C "$out" {TARGET} cnb_static_smoke\n'
         # gn reports errors on stdout: show them instead of hiding them in the file.
         # MSYS2_ARG_CONV_EXCL: Git Bash on Windows would turn //net:... into /net:...
         'if ! MSYS2_ARG_CONV_EXCL=\'*\' ./gn/out/gn desc "$out" //net:cnb_static_smoke --format=json > "$out/STATIC-LINK.json"; then\n'
         '  cat "$out/STATIC-LINK.json" >&2\n'
         '  exit 1\n'
         'fi\n', 1),
    ), "build.sh")

    import half_close
    import page_requests
    changes = half_close.prepare(net, edit)
    page_requests.prepare(net, edit, changes)
    # BBRv2 starts at one window per round trip, CUBIC at two, and an upload too
    # small to measure the path by keeps that rate: several tunnels opening at
    # once would share packets where NaiveProxy's (CUBIC) each send their own.
    changes[source / BBR2] = edit((source / BBR2).read_text(), (
        ("    pacing_rate_ = QuicBandwidth::FromBytesAndTimeDelta(cwnd_, model_.MinRtt());",
         "    pacing_rate_ =\n"
         "        QuicBandwidth::FromBytesAndTimeDelta(2 * cwnd_, model_.MinRtt());", 1),
    ), BBR2)
    for path, text in changes.items():
        path.write_text(text)
    for dest, data in contents.items():
        (tools / dest).write_bytes(data)
    build.write_text(existing + "\n\n" + target)
    script.write_text(new_script)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} <naiveproxy/src>")
    install(sys.argv[1])
