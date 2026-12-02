#ifndef TROJAN_CHROMIUM_BRIDGE_H_
#define TROJAN_CHROMIUM_BRIDGE_H_

#include <stddef.h>
#include <stdint.h>

// Exported from the shared library on every platform; Chromium builds with
// hidden visibility by default.
#if defined(_WIN32)
#if defined(TROJAN_NET_IMPLEMENTATION)
#define TROJAN_NET_API __declspec(dllexport)
#else
#define TROJAN_NET_API __declspec(dllimport)
#endif
#else
#define TROJAN_NET_API __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

// Data is borrowed for the duration of the callback. Accepted operations call
// back once, including when a tunnel is closed. Negative results are net errors.
typedef void (*trojan_net_done)(void* context, int result, const char* data);

// The native runtime is process-wide. Configure once, before opening tunnels.
TROJAN_NET_API uint32_t trojan_net_abi(void);
TROJAN_NET_API int trojan_net_start(const char* proxy_url, const char* host_rules);
TROJAN_NET_API uint64_t trojan_net_open(const char* host, uint16_t port, trojan_net_done done,
                         void* context);
// ABI 2: a TLS connection straight to host:port with Chrome's TLS stack,
// verifying the certificate for `sni` (NULL: use host). Read, write and close
// work the same as for proxy tunnels.
TROJAN_NET_API uint64_t trojan_net_open_tls(const char* host, uint16_t port, const char* sni,
                             trojan_net_done done, void* context);
TROJAN_NET_API void trojan_net_read(uint64_t stream, size_t size, trojan_net_done done,
                     void* context);
TROJAN_NET_API void trojan_net_write(uint64_t stream, const char* data, size_t size,
                      trojan_net_done done, void* context);
TROJAN_NET_API void trojan_net_close(uint64_t stream);

#ifdef __cplusplus
}
#endif
#endif
