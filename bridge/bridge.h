#ifndef CHROMIUM_NET_BRIDGE_H_
#define CHROMIUM_NET_BRIDGE_H_

#include <stddef.h>
#include <stdint.h>

// Version of this interface, returned by cnb_abi().
// 1: proxy tunnels (start/open/read/write/close).
// 2: adds cnb_open_tls, a direct TLS connection with Chrome's TLS stack.
// 3: adds cnb_set_option, runtime options given before cnb_start.
// 4: adds cnb_shutdown_write; the peer's end of data no longer ends ours.
#define CNB_ABI_VERSION 4

// Define CNB_STATIC when linking the archive. The DLL uses a .def export list
// so the same Windows object files can also be used by static callers.
#if defined(_WIN32)
#if defined(CNB_STATIC) || defined(CNB_IMPLEMENTATION)
#define CNB_API
#else
#define CNB_API __declspec(dllimport)
#endif
#else
#define CNB_API __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

// Contract for callers:
//
// - Every call that takes a callback calls it exactly once, possibly before the
//   call returns and possibly on Chromium's network thread. Negative results
//   are Chromium net errors (net/base/net_error_list.h).
// - `data` passed to a callback is only valid during the callback; copy it.
// - The runtime is process-wide. cnb_start succeeds at most once; Chromium's
//   threads then run until the process exits, so the library must stay loaded
//   (never dlclose/FreeLibrary it after a successful start).
// - cnb_close returns at once; the stream is torn down on the network thread.
//   Pending callbacks on it complete with ERR_ABORTED. Writes that were already
//   accepted are still sent for up to 30 seconds, like closing a socket (over
//   HTTP/3 until the proxy has acknowledged them).
typedef void (*cnb_done)(void* context, int result, const char* data);

// The interface version, CNB_ABI_VERSION of the library.
CNB_API uint32_t cnb_abi(void);

// Start the runtime with a NaiveProxy proxy URL (https://user:pass@host:port for
// HTTP/2, quic://... for HTTP/3) and optional host resolver rules ("MAP host
// ip"; NULL or "" for none). Returns 0, or a net error. Direct TLS streams do
// not use the proxy, but a valid one is still required.
//
// Tunnels share one connection to the proxy, which first loads the proxy's
// home page like NaiveProxy does; the tunnels that open it wait for that, for
// up to 5 seconds once it is connected.
CNB_API int cnb_start(const char* proxy_url, const char* host_rules);

// ABI 3: set a runtime option; only before cnb_start succeeds. Returns 0,
// ERR_INVALID_ARGUMENT for a NULL, unknown name or value (nothing changes), or
// ERR_FAILED once the runtime has started. A later call replaces the value; an
// option set before a failed start still applies to the next one. Options:
//
//   "quic_congestion_control": "cubic" (Chromium's default when unset), "bbr"
//       or "bbr2" -- the congestion controller of the QUIC connections the
//       runtime opens (QUICHE's quic_default_to_bbr / _v2 flags, process-wide).
CNB_API int cnb_set_option(const char* name, const char* value);

// A tunnel to host:port through the proxy. Returns the stream id (0 on
// immediate failure); the callback reports 0 when it is open, or a net error.
// `host` is a host name, an IPv4 address or an IPv6 address with or without
// brackets ("::1" or "[::1]"); anything else, such as user info, a port, a
// path, a query or a fragment, fails at once with ERR_INVALID_ARGUMENT.
CNB_API uint64_t cnb_open(const char* host, uint16_t port, cnb_done done,
                          void* context);

// ABI 2: a TLS connection straight to host:port with Chrome's TLS stack and
// Chrome's ALPN, verifying the certificate for `sni` (NULL: use host). `host`
// is checked like cnb_open's. Read, write and close work the same as for proxy
// tunnels.
CNB_API uint64_t cnb_open_tls(const char* host, uint16_t port, const char* sni,
                              cnb_done done, void* context);

// Read up to `size` bytes (1..65536). The callback gets the byte count and the
// data, 0 at end of stream, or a net error. One read per stream at a time.
CNB_API void cnb_read(uint64_t stream, size_t size, cnb_done done,
                      void* context);

// Queue `size` bytes (1..65536) for sending; the data is copied before the call
// returns. The callback reports `size` once the bytes are accepted into the
// stream's send queue (at once while it has room), or a net error, in which
// case none of these bytes will be sent. One write per stream at a time.
// Writes copied but not yet taken in by the network thread are capped at 16 MiB
// over all streams; past that a write fails at once with
// ERR_INSUFFICIENT_RESOURCES and may be retried later.
CNB_API void cnb_write(uint64_t stream, const char* data, size_t size,
                       cnb_done done, void* context);

// ABI 4: end the write side, behind every accepted write: END_STREAM on an
// HTTP/2 tunnel, FIN on an HTTP/3 one, close_notify on a TLS connection. The
// callback reports 0 once all of it has left the stream's buffers, so cnb_close
// no longer cuts it off, or a net error (ERR_NOT_IMPLEMENTED for a tunnel
// through an HTTP/1.1 proxy). Not while a write's callback is outstanding.
// Later writes fail; reads go on until the peer ends its side, and a peer that
// ended its side first can still be written to. Repeating it reports the first
// result again.
CNB_API void cnb_shutdown_write(uint64_t stream, cnb_done done, void* context);

CNB_API void cnb_close(uint64_t stream);

// Earlier names of the same functions, kept for existing callers.
typedef cnb_done trojan_net_done;
CNB_API uint32_t trojan_net_abi(void);
CNB_API int trojan_net_start(const char* proxy_url, const char* host_rules);
CNB_API uint64_t trojan_net_open(const char* host, uint16_t port,
                                 trojan_net_done done, void* context);
CNB_API uint64_t trojan_net_open_tls(const char* host, uint16_t port,
                                     const char* sni, trojan_net_done done,
                                     void* context);
CNB_API void trojan_net_read(uint64_t stream, size_t size,
                             trojan_net_done done, void* context);
CNB_API void trojan_net_write(uint64_t stream, const char* data, size_t size,
                              trojan_net_done done, void* context);
CNB_API void trojan_net_close(uint64_t stream);

#ifdef __cplusplus
}
#endif
#endif  // CHROMIUM_NET_BRIDGE_H_
