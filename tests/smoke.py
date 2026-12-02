"""Load a built bridge library and make real TLS connections through it.

    python tests/smoke.py path/to/libtrojan_chromium.{so,dylib} | trojan_chromium.dll

Checks, using only the library and the network:
  1. the ABI version and that every exported function resolves;
  2. a direct TLS connection with Chrome's stack to a public HTTPS host, whose
     certificate Chromium verifies, followed by an HTTP exchange over it;
  3. a connection whose certificate does not match the requested name fails.

Proxy tunnels (trojan_net_open) need a NaiveProxy-compatible server and are
covered by the consuming project's integration tests.
"""
import ctypes
import os
import sys
import threading

HOST = os.environ.get("SMOKE_HOST", "www.google.com")
TIMEOUT = 30
EXPECTED_ABI = 2
# trojan_net_start needs a proxy to configure; direct TLS connections never use it.
UNUSED_PROXY = b"https://user:pass@proxy.invalid:443"
H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + bytes([0, 0, 0, 4, 0, 0, 0, 0, 0])

DONE = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p)


class Call:
    """One asynchronous bridge call: wait for its single completion."""

    def __init__(self):
        self.event = threading.Event()
        self.result = None
        self.data = b""
        self.callback = DONE(self._done)  # kept alive until the call completes

    def _done(self, _context, result, data):
        self.result = result
        if result > 0 and data:
            self.data = ctypes.string_at(data, result)
        self.event.set()

    def wait(self, what):
        if not self.event.wait(TIMEOUT):
            raise SystemExit(f"FAIL: {what} timed out after {TIMEOUT}s")
        return self.result


def load(path):
    lib = ctypes.CDLL(path)
    lib.trojan_net_abi.restype = ctypes.c_uint32
    lib.trojan_net_start.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
    lib.trojan_net_start.restype = ctypes.c_int
    lib.trojan_net_open.argtypes = [ctypes.c_char_p, ctypes.c_uint16, DONE, ctypes.c_void_p]
    lib.trojan_net_open.restype = ctypes.c_uint64
    lib.trojan_net_open_tls.argtypes = [
        ctypes.c_char_p, ctypes.c_uint16, ctypes.c_char_p, DONE, ctypes.c_void_p]
    lib.trojan_net_open_tls.restype = ctypes.c_uint64
    lib.trojan_net_read.argtypes = [ctypes.c_uint64, ctypes.c_size_t, DONE, ctypes.c_void_p]
    lib.trojan_net_read.restype = None
    lib.trojan_net_write.argtypes = [
        ctypes.c_uint64, ctypes.c_char_p, ctypes.c_size_t, DONE, ctypes.c_void_p]
    lib.trojan_net_write.restype = None
    lib.trojan_net_close.argtypes = [ctypes.c_uint64]
    lib.trojan_net_close.restype = None
    return lib


def open_tls(lib, host, sni):
    call = Call()
    stream = lib.trojan_net_open_tls(host, 443, sni, call.callback, None)
    return stream, call.wait(f"TLS connection to {host.decode()} (SNI {sni})")


def main(path):
    lib = load(path)
    abi = lib.trojan_net_abi()
    if abi != EXPECTED_ABI:
        raise SystemExit(f"FAIL: ABI {abi}, expected {EXPECTED_ABI}")
    print(f"ABI {abi}")
    if lib.trojan_net_start(UNUSED_PROXY, b"") != 0:
        raise SystemExit("FAIL: trojan_net_start")

    host = HOST.encode()
    stream, result = open_tls(lib, host, None)
    if result != 0 or not stream:
        raise SystemExit(f"FAIL: TLS connection to {HOST}: net error {result}")
    write = Call()
    lib.trojan_net_write(stream, H2_PREFACE, len(H2_PREFACE), write.callback, None)
    if write.wait("write") < 0:
        raise SystemExit(f"FAIL: write: net error {write.result}")
    read = Call()
    lib.trojan_net_read(stream, 65536, read.callback, None)
    if read.wait("read") <= 0:
        raise SystemExit(f"FAIL: read: net error {read.result}")
    reply = read.data
    lib.trojan_net_close(stream)
    # Chrome offers ALPN h2 and http/1.1. An HTTP/2 server answers the preface
    # with a SETTINGS frame (type 4); an HTTP/1.1 one rejects it as a request.
    if len(reply) >= 9 and reply[3] == 4:
        kind = "HTTP/2 SETTINGS"
    elif reply.startswith(b"HTTP/1."):
        kind = "HTTP/1.1 response"
    else:
        raise SystemExit(f"FAIL: unexpected reply {reply[:32]!r}")
    print(f"TLS to {HOST}: certificate verified, {kind} ({len(reply)} bytes)")

    _, result = open_tls(lib, host, b"wrong-name.invalid")
    if result >= 0:
        raise SystemExit("FAIL: a certificate for the wrong name was accepted")
    print(f"Wrong name rejected: net error {result}")
    print("PASS")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    main(os.path.abspath(sys.argv[1]))
    sys.stdout.flush()
    # Chromium's threads live for the rest of the process; skip interpreter teardown.
    os._exit(0)
