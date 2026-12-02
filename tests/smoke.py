"""Load a built bridge library and make real TLS connections through it.

    python tests/smoke.py path/to/libchromium_net_bridge.{so,dylib} | chromium_net_bridge.dll

Checks, using only the library and the network:
  1. both sets of exports (cnb_* and the earlier trojan_net_*) resolve and
     report the same ABI, and they share one runtime;
  2. a direct TLS connection with Chrome's stack to a public HTTPS host, whose
     certificate Chromium verifies, followed by an HTTP exchange over it;
  3. a connection asking for a name the certificate does not cover fails with
     ERR_CERT_COMMON_NAME_INVALID.

Proxy tunnels (cnb_open) need a NaiveProxy-compatible server and are covered by
the consuming project's integration tests.
"""
import ctypes
import os
import sys
import threading

HOST = os.environ.get("SMOKE_HOST", "www.google.com")
TIMEOUT = 30
EXPECTED_ABI = 2
ERR_CERT_COMMON_NAME_INVALID = -200
# cnb_start needs a proxy to configure; direct TLS connections never use it.
UNUSED_PROXY = b"https://user:pass@proxy.invalid:443"
H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + bytes([0, 0, 0, 4, 0, 0, 0, 0, 0])
FUNCTIONS = ("abi", "start", "open", "open_tls", "read", "write", "close")

DONE = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p)
# Every callback object stays referenced until the process exits: Chromium may
# still call one after a wait timed out.
_callbacks = []


def fail(message):
    print(f"FAIL: {message}", flush=True)
    # Leave without interpreter teardown, which would free callbacks that
    # Chromium's threads may still call.
    os._exit(1)


class Call:
    """One asynchronous bridge call: wait for its single completion."""

    def __init__(self):
        self.event = threading.Event()
        self.result = None
        self.data = b""
        self.callback = DONE(self._done)
        _callbacks.append(self.callback)

    def _done(self, _context, result, data):
        self.result = result
        if result > 0 and data:
            self.data = ctypes.string_at(data, result)
        self.event.set()

    def wait(self, what):
        if not self.event.wait(TIMEOUT):
            fail(f"{what} timed out after {TIMEOUT}s")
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


def load(path):
    lib = ctypes.CDLL(path)
    apis = []
    for prefix in ("cnb_", "trojan_net_"):
        missing = [prefix + f for f in FUNCTIONS if not hasattr(lib, prefix + f)]
        if missing:
            fail(f"missing exports: {', '.join(missing)}")
        apis.append(Api(lib, prefix))
    return apis


def open_tls(api, host, sni):
    call = Call()
    stream = api.open_tls(host, 443, sni, call.callback, None)
    return stream, call.wait(f"TLS connection to {host.decode()} (SNI {sni})")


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


def main(path):
    api, old = load(path)
    abi, old_abi = api.abi(), old.abi()
    if abi != EXPECTED_ABI or old_abi != abi:
        fail(f"ABI cnb {abi}, trojan_net {old_abi}; expected {EXPECTED_ABI}")
    print(f"ABI {abi}; cnb_* and trojan_net_* exports resolve")

    bad = Call()
    if api.open_tls(None, 443, None, bad.callback, None) != 0 or bad.wait("null host") >= 0:
        fail("a NULL host was not rejected")
    if api.start(UNUSED_PROXY, None) != 0:
        fail("cnb_start")
    if old.start(UNUSED_PROXY, None) == 0:
        fail("a second start succeeded")

    host = HOST.encode()
    stream, result = open_tls(api, host, None)
    if result != 0 or not stream:
        fail(f"TLS connection to {HOST}: net error {result}")
    write = Call()
    api.write(stream, H2_PREFACE, len(H2_PREFACE), write.callback, None)
    if write.wait("write") != len(H2_PREFACE):
        fail(f"write: result {write.result}")
    # Chrome offers ALPN h2 and http/1.1. An HTTP/2 server answers the preface
    # with a SETTINGS frame (type 4); an HTTP/1.1 one rejects it as a request.
    reply = read_at_least(api, stream, 9)
    if reply[3] == 4:
        kind = "HTTP/2 SETTINGS"
    elif reply.startswith(b"HTTP/1."):
        kind = "HTTP/1.1 response"
    else:
        fail(f"unexpected reply {reply[:32]!r}")
    old.close(stream)  # the earlier names drive the same runtime
    print(f"TLS to {HOST}: certificate verified, {kind}")

    _, result = open_tls(api, host, b"wrong-name.invalid")
    if result != ERR_CERT_COMMON_NAME_INVALID:
        fail(f"wrong certificate name: net error {result}, "
             f"expected {ERR_CERT_COMMON_NAME_INVALID} (ERR_CERT_COMMON_NAME_INVALID)")
    print(f"Wrong name rejected: ERR_CERT_COMMON_NAME_INVALID")
    print("PASS", flush=True)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    try:
        main(os.path.abspath(sys.argv[1]))
    except BaseException as error:  # noqa: BLE001 - any failure ends the process here
        fail(f"{type(error).__name__}: {error}")
    sys.stdout.flush()
    # Chromium's threads live for the rest of the process; skip interpreter teardown.
    os._exit(0)
