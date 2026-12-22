"""Load a built bridge library and exercise it end to end.

    python tests/smoke.py path/to/libchromium_net_bridge.{so,dylib} | chromium_net_bridge.dll

Checks, using only the library, a local proxy and the network:
  1. both sets of exports (cnb_* and the earlier trojan_net_*) resolve and
     report the ABI declared in bridge/bridge.h;
  2. hosts are validated before anything starts: user info, ports, paths,
     queries, fragments and whitespace are rejected with ERR_INVALID_ARGUMENT,
     host names and IPv4/IPv6 addresses (bare or bracketed) are accepted;
  3. cnb_set_option (ABI 3, cnb_* only) refuses NULL, unknown names and
     unknown values and takes every valid one before the start; a cnb_start
     with invalid arguments fails and leaves nothing behind: then several
     threads start at once with valid ones and exactly one succeeds; after
     that cnb_set_option fails with ERR_FAILED;
  4. proxy tunnels: cnb_open through a local HTTP proxy sends a CONNECT for the
     canonical host (lower case, IPv6 in brackets), and data round-trips;
     cnb_shutdown_write (ABI 4) reports that HTTP/1.1 cannot do it;
  5. a direct TLS connection with Chrome's stack to a public HTTPS host, whose
     certificate Chromium verifies, followed by an HTTP exchange over it and
     cnb_shutdown_write, after which writes fail;
  6. a connection asking for a name the certificate does not cover fails with
     ERR_CERT_COMMON_NAME_INVALID;
  7. in a second process (the runtime starts once per process), a tunnel
     through a quic:// proxy: a local UDP socket receives the QUIC session's
     first datagram, which is only sent after the session started reading,
     echoes it back and receives more. This is where the session reads its
     UDP socket (ReadMultiple or Read, depending on enabled features). The
     child sets quic_congestion_control to bbr2 first, so the session runs
     with BBRv2 (that the flag picks it is checked by the consuming project).

Tunnels through a NaiveProxy server (HTTPS, padding) are covered by the
consuming project's integration tests.
"""
import ctypes
import os
from pathlib import Path
import queue
import re
import socket
import subprocess
import sys
import threading

HOST = os.environ.get("SMOKE_HOST", "www.google.com")
TIMEOUT = 30
HEADER = Path(__file__).resolve().parent.parent / "bridge" / "bridge.h"
ERR_FAILED = -2
ERR_INVALID_ARGUMENT = -4
ERR_NOT_IMPLEMENTED = -11
ERR_SOCKET_NOT_CONNECTED = -15
ERR_CERT_COMMON_NAME_INVALID = -200
H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + bytes([0, 0, 0, 4, 0, 0, 0, 0, 0])
FUNCTIONS = ("abi", "start", "open", "open_tls", "read", "write", "close")
TUNNEL_PORT = 7  # Never connected to: the local proxy answers for it.
STARTERS = 8

INVALID_HOSTS = (
    b"", b"user@example.com", b"user:pass@example.com", b"example.com/path",
    b"example.com?query", b"example.com#fragment", b"example.com:443",
    b"[::1]:443", b"::1]", b"[::1", b"[example.com]", b"[127.0.0.1]",
    b"fe80::1%eth0", b"exa mple.com", b" example.com", b"example.com\t",
    b"example.com\r\n", b"http://example.com", b"example.com\\path",
    b"exam%70le.com",
)
# Valid host -> the host the CONNECT request must name.
VALID_HOSTS = (
    (b"Example.COM", "example.com"),
    (b"127.0.0.1", "127.0.0.1"),
    (b"::1", "[::1]"),
    (b"[::1]", "[::1]"),
    (b"[0:0::1]", "[::1]"),
)

DONE = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p)
# Every callback object stays referenced until the process exits: Chromium may
# still call one after a wait timed out.
_callbacks = []


def fail(message):
    print(f"FAIL: {message}", flush=True)
    # Leave without interpreter teardown, which would free callbacks that
    # Chromium's threads may still call.
    os._exit(1)


def expected_abi():
    match = re.search(r"^#define CNB_ABI_VERSION (\d+)\s*$", HEADER.read_text(), re.M)
    if not match:
        fail(f"no CNB_ABI_VERSION in {HEADER}")
    return int(match.group(1))


class Call:
    """One asynchronous bridge call: wait for its single completion."""

    def __init__(self):
        self.event = threading.Event()
        self.result = None
        self.calls = 0
        self.data = b""
        self.callback = DONE(self._done)
        _callbacks.append(self.callback)

    def _done(self, _context, result, data):
        self.calls += 1
        self.result = result
        if result > 0 and data:
            self.data = ctypes.string_at(data, result)
        self.event.set()

    def wait(self, what):
        if not self.event.wait(TIMEOUT):
            fail(f"{what} timed out after {TIMEOUT}s")
        if self.calls != 1:
            fail(f"{what}: callback ran {self.calls} times")
        return self.result


class Api:
    def __init__(self, lib, prefix):
        get = lambda name: getattr(lib, prefix + name)
        self.abi = get("abi")
        self.abi.restype = ctypes.c_uint32
        self.start = get("start")
        self.start.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        self.start.restype = ctypes.c_int
        self.open = get("open")
        self.open.argtypes = [ctypes.c_char_p, ctypes.c_uint16, DONE, ctypes.c_void_p]
        self.open.restype = ctypes.c_uint64
        self.open_tls = get("open_tls")
        self.open_tls.argtypes = [
            ctypes.c_char_p, ctypes.c_uint16, ctypes.c_char_p, DONE, ctypes.c_void_p]
        self.open_tls.restype = ctypes.c_uint64
        self.read = get("read")
        self.read.argtypes = [ctypes.c_uint64, ctypes.c_size_t, DONE, ctypes.c_void_p]
        self.read.restype = None
        self.write = get("write")
        self.write.argtypes = [
            ctypes.c_uint64, ctypes.c_char_p, ctypes.c_size_t, DONE, ctypes.c_void_p]
        self.write.restype = None
        self.close = get("close")
        self.close.argtypes = [ctypes.c_uint64]
        self.close.restype = None
        # ABI 3 added it under the cnb_ names only.
        self.set_option = getattr(lib, "cnb_set_option", None) if prefix == "cnb_" else None
        if self.set_option is not None:
            self.set_option.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
            self.set_option.restype = ctypes.c_int
        # So did ABI 4.
        self.shutdown_write = (
            getattr(lib, "cnb_shutdown_write", None) if prefix == "cnb_" else None)
        if self.shutdown_write is not None:
            self.shutdown_write.argtypes = [ctypes.c_uint64, DONE, ctypes.c_void_p]
            self.shutdown_write.restype = None


class ConnectProxy:
    """A local HTTP proxy: answers CONNECT, then echoes the tunnel's bytes."""

    def __init__(self):
        self.server = socket.create_server(("127.0.0.1", 0))
        self.port = self.server.getsockname()[1]
        self.requests = queue.Queue()
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            conn, _ = self.server.accept()
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        with conn:
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = conn.recv(4096)
                if not chunk or len(head) > 65536:
                    return  # e.g. a backup connection that was never used
                head += chunk
            head, _, rest = head.partition(b"\r\n\r\n")
            request = head.split(b"\r\n", 1)[0].decode("latin-1")
            self.requests.put(request)
            if not request.startswith("CONNECT "):
                conn.sendall(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
                return
            conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n" + rest)
            while data := conn.recv(65536):
                conn.sendall(data)

    def next_request(self, what):
        try:
            return self.requests.get(timeout=TIMEOUT)
        except queue.Empty:
            fail(f"{what}: the proxy got no request (was a closed tunnel reused?)")


def load(path):
    lib = ctypes.CDLL(path)
    apis = []
    for prefix in ("cnb_", "trojan_net_"):
        missing = [prefix + f for f in FUNCTIONS if not hasattr(lib, prefix + f)]
        if missing:
            fail(f"missing exports: {', '.join(missing)}")
        apis.append(Api(lib, prefix))
    if apis[0].set_option is None:
        fail("missing export: cnb_set_option")
    if apis[0].shutdown_write is None:
        fail("missing export: cnb_shutdown_write")
    return apis


def open_stream(api, host, what, tls=False, sni=None):
    call = Call()
    if tls:
        stream = api.open_tls(host, 443, sni, call.callback, None)
    else:
        stream = api.open(host, TUNNEL_PORT, call.callback, None)
    return stream, call.wait(what)


def read_at_least(api, stream, size):
    data = b""
    while len(data) < size:
        call = Call()
        api.read(stream, 65536, call.callback, None)
        if call.wait("read") <= 0:
            fail(f"read: {'end of stream' if call.result == 0 else f'net error {call.result}'}"
                 f" after {len(data)} bytes")
        data += call.data
    return data


def write(api, stream, data):
    call = Call()
    api.write(stream, data, len(data), call.callback, None)
    if call.wait("write") != len(data):
        fail(f"write: result {call.result}")


def shutdown_write(api, stream, expected, what):
    """End the write side twice (the result stays), then try to write."""
    for _ in range(2):
        call = Call()
        api.shutdown_write(stream, call.callback, None)
        if call.wait(what) != expected:
            fail(f"{what}: result {call.result}, expected {expected}")
    if stream:
        call = Call()
        api.write(stream, b"late", 4, call.callback, None)
        if call.wait("late write") != ERR_SOCKET_NOT_CONNECTED:
            fail(f"{what}: a later write got {call.result}")


def check_hosts(api, started):
    """Invalid hosts fail at once; valid ones get past validation."""
    for host in INVALID_HOSTS:
        for tls in (False, True):
            name = f"cnb_open{'_tls' if tls else ''}({host!r})"
            stream, result = open_stream(api, host, name, tls)
            if stream != 0 or result != ERR_INVALID_ARGUMENT:
                fail(f"{name}: stream {stream}, result {result}; "
                     f"expected 0 and ERR_INVALID_ARGUMENT")
    if not started:
        # Before cnb_start a valid host passes validation and then fails for
        # want of a runtime: ERR_FAILED, not ERR_INVALID_ARGUMENT.
        for host, _ in VALID_HOSTS:
            stream, result = open_stream(api, host, f"cnb_open({host!r})")
            if stream != 0 or result != ERR_FAILED:
                fail(f"cnb_open({host!r}) before start: stream {stream}, result {result}; "
                     "expected a valid host, then ERR_FAILED")
    print(f"Hosts: {len(INVALID_HOSTS)} invalid rejected, {len(VALID_HOSTS)} valid accepted")


INVALID_OPTIONS = (
    (None, b"bbr2"), (b"quic_congestion_control", None),
    (b"quic_congestion_control", b""), (b"quic_congestion_control", b"reno"),
    (b"quic_congestion_control", b"BBR2"), (b"quic_congestion_control", b"bbr2 "),
    (b"", b"bbr2"), (b"no_such_option", b"bbr2"), (b"QUIC_CONGESTION_CONTROL", b"bbr2"),
)
CONGESTION_CONTROLS = (b"bbr", b"bbr2", b"cubic")


def check_options_before_start(api):
    for name, value in INVALID_OPTIONS:
        if api.set_option(name, value) != ERR_INVALID_ARGUMENT:
            fail(f"cnb_set_option({name!r}, {value!r}) was not rejected")
    # Every valid value is taken; the last one (cubic, Chromium's default) stays.
    for value in CONGESTION_CONTROLS:
        if api.set_option(b"quic_congestion_control", value) != 0:
            fail(f"cnb_set_option(quic_congestion_control, {value!r}) failed")
    print(f"Options: {len(INVALID_OPTIONS)} invalid rejected, "
          f"{len(CONGESTION_CONTROLS)} congestion controllers taken before start")


def check_options_after_start(api):
    for value in CONGESTION_CONTROLS:
        if api.set_option(b"quic_congestion_control", value) != ERR_FAILED:
            fail(f"cnb_set_option({value!r}) after start: expected ERR_FAILED")
    if api.set_option(b"no_such_option", b"x") != ERR_INVALID_ARGUMENT:
        fail("an invalid option after start: expected ERR_INVALID_ARGUMENT")
    print("Options: fixed after start (ERR_FAILED)")


def check_start(apis, proxy_url):
    api, old = apis
    if api.start(None, None) != ERR_INVALID_ARGUMENT:
        fail("cnb_start(NULL) was not rejected")
    for bad in (b"not a proxy", b"ftp://proxy.invalid:21", b"https://"):
        if api.start(bad, None) == 0:
            fail(f"cnb_start({bad!r}) succeeded")
    # A failed start leaves nothing behind: valid arguments still work, once.
    barrier = threading.Barrier(STARTERS)
    results = [None] * STARTERS

    def start(i):
        barrier.wait()
        results[i] = apis[i % 2].start(proxy_url, None)

    threads = [threading.Thread(target=start, args=(i,)) for i in range(STARTERS)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(TIMEOUT)
        if thread.is_alive():
            fail("concurrent cnb_start did not return")
    if results.count(0) != 1:
        fail(f"concurrent cnb_start results {results}; expected exactly one 0")
    if old.start(proxy_url, None) == 0:
        fail("a later start succeeded")
    print(f"Start: invalid arguments rejected, then 1 of {STARTERS} concurrent starts won")


def check_tunnels(api, proxy):
    for host, canonical in VALID_HOSTS:
        what = f"tunnel to {host.decode()}"
        stream, result = open_stream(api, host, what)
        if result != 0 or not stream:
            fail(f"{what}: stream {stream}, net error {result}")
        request = proxy.next_request(what)
        expected = f"CONNECT {canonical}:{TUNNEL_PORT} HTTP/1.1"
        if request != expected:
            fail(f"{what}: proxy got {request!r}, expected {expected!r}")
        payload = b"ping " + host
        write(api, stream, payload)
        echo = read_at_least(api, stream, len(payload))
        if echo != payload:
            fail(f"{what}: echoed {echo!r}, expected {payload!r}")
        # HTTP/1.1 has no way to end one side of a tunnel.
        shutdown_write(api, stream, ERR_NOT_IMPLEMENTED, "cnb_shutdown_write on HTTP/1.1")
        api.close(stream)
    shutdown_write(api, 0, ERR_INVALID_ARGUMENT, "cnb_shutdown_write(0)")
    print(f"Tunnels: {len(VALID_HOSTS)} CONNECTs to canonical hosts, data round-trips")


def check_tls(api, old):
    host = HOST.encode()
    stream, result = open_stream(api, host, f"TLS connection to {HOST}", tls=True)
    if result != 0 or not stream:
        fail(f"TLS connection to {HOST}: net error {result}")
    write(api, stream, H2_PREFACE)
    # Chrome offers ALPN h2 and http/1.1. An HTTP/2 server answers the preface
    # with a SETTINGS frame (type 4); an HTTP/1.1 one rejects it as a request.
    reply = read_at_least(api, stream, 9)
    if reply[3] == 4:
        kind = "HTTP/2 SETTINGS"
    elif reply.startswith(b"HTTP/1."):
        kind = "HTTP/1.1 response"
    else:
        fail(f"unexpected reply {reply[:32]!r}")
    shutdown_write(api, stream, 0, "cnb_shutdown_write on TLS")
    old.close(stream)  # the earlier names drive the same runtime
    print(f"TLS to {HOST}: certificate verified, {kind}, write side ended")

    _, result = open_stream(api, host, "TLS with a wrong name", tls=True,
                            sni=b"wrong-name.invalid")
    if result != ERR_CERT_COMMON_NAME_INVALID:
        fail(f"wrong certificate name: net error {result}, "
             f"expected {ERR_CERT_COMMON_NAME_INVALID} (ERR_CERT_COMMON_NAME_INVALID)")
    print("Wrong name rejected: ERR_CERT_COMMON_NAME_INVALID")


def quic_child(path):
    """Open a tunnel through a quic:// proxy that is only a local UDP socket."""
    api, _ = load(path)
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))
    server.settimeout(TIMEOUT)
    port = server.getsockname()[1]
    if api.set_option(b"quic_congestion_control", b"bbr2") != 0:
        fail("cnb_set_option(quic_congestion_control, bbr2) failed")
    if api.start(f"quic://127.0.0.1:{port}".encode(), None) != 0:
        fail("cnb_start with a quic:// proxy failed")
    call = Call()
    stream = api.open(b"127.0.0.1", TUNNEL_PORT, call.callback, None)
    count = 0
    try:
        # The session starts reading its socket before it sends anything.
        first, client = server.recvfrom(65536)
        count = 1
        # Hand it a datagram to read (its own, which it drops), then wait for
        # it to send again, still alive.
        server.sendto(first, client)
        while count < 3:
            server.recvfrom(65536)
            count += 1
    except socket.timeout:
        fail(f"QUIC: {count} datagrams from the session in {TIMEOUT}s; "
             f"open result {call.result}")
    if stream:
        api.close(stream)
    print(f"QUIC (bbr2): the session read its UDP socket and sent {count} datagrams")


def check_quic(path):
    child = subprocess.run([sys.executable, os.path.abspath(__file__), "--quic", path],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           text=True, timeout=TIMEOUT * 2)
    output = child.stdout.strip()
    if child.returncode != 0:
        # Unsigned, so a Windows exception code reads as e.g. 0x80000003.
        fail(f"QUIC check exited with {child.returncode} "
             f"({child.returncode & 0xFFFFFFFF:#x}): {output}")
    print(output)


def main(path):
    apis = load(path)
    api, old = apis
    want = expected_abi()
    abi, old_abi = api.abi(), old.abi()
    if abi != want or old_abi != abi:
        fail(f"ABI cnb {abi}, trojan_net {old_abi}; expected {want} (bridge.h)")
    print(f"ABI {abi}; cnb_* and trojan_net_* exports resolve")

    check_hosts(api, started=False)
    check_options_before_start(api)
    proxy = ConnectProxy()
    check_start(apis, f"http://127.0.0.1:{proxy.port}".encode())
    check_options_after_start(api)
    check_hosts(api, started=True)
    check_tunnels(api, proxy)
    check_tls(api, old)
    check_quic(path)
    print("PASS", flush=True)


if __name__ == "__main__":
    quic = sys.argv[1:2] == ["--quic"]
    if len(sys.argv) != 2 + quic:
        raise SystemExit(__doc__)
    try:
        (quic_child if quic else main)(os.path.abspath(sys.argv[-1]))
    except BaseException as error:  # noqa: BLE001 - any failure ends the process here
        fail(f"{type(error).__name__}: {error}")
    sys.stdout.flush()
    # Chromium's threads live for the rest of the process; skip interpreter teardown.
    os._exit(0)
