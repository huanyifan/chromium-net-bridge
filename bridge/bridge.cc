// Build inside the pinned NaiveProxy Chromium tree.
#define CNB_IMPLEMENTATION
#include "net/tools/naive/cnb_bridge.h"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <deque>
#include <iterator>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include "base/functional/bind.h"
#include "base/no_destructor.h"
#include "base/strings/strcat.h"
#include "base/synchronization/lock.h"
#include "base/synchronization/waitable_event.h"
#include "base/threading/thread.h"
#include "base/time/time.h"
#include "build/build_config.h"
#include "net/base/io_buffer.h"
#include "net/base/ip_address.h"
#include "net/base/load_flags.h"
#include "net/base/net_errors.h"
#include "net/base/host_port_pair.h"
#include "net/base/network_anonymization_key.h"
#include "net/base/url_util.h"
#include "net/dns/host_resolver.h"
#include "net/http/http_network_session.h"
#include "net/http/http_transaction_factory.h"
#include "net/log/net_log_source.h"
#include "net/net_buildflags.h"
#include "net/proxy_resolution/proxy_info.h"
#include "net/quic/set_quic_flag.h"
#include "net/socket/client_socket_factory.h"
#include "net/socket/cnb_half_close.h"
#include "net/socket/ssl_client_socket.h"
#include "net/socket/stream_socket.h"
#include "net/third_party/quiche/src/quiche/quic/platform/api/quic_flags.h"
#include "net/ssl/ssl_config.h"

#include "base/timer/timer.h"
#include "net/log/net_log_with_source.h"
#include "net/quic/quic_session_key.h"
#include "net/quic/quic_session_pool.h"
#include "net/socket/client_socket_handle.h"
#include "net/socket/client_socket_pool_manager.h"
#include "net/spdy/spdy_session.h"
#include "net/spdy/spdy_session_key.h"
#include "net/spdy/spdy_session_pool.h"
#include "net/tools/naive/naive_padding_socket.h"
#include "net/tools/naive/preamble_getter.h"
#include "url/scheme_host_port.h"
#include "url/url_canon.h"

// Reuse NaiveProxy's exact context setup for authentication, TLS and QUIC.
// Its executable entry point and listeners are never invoked.
#define main CnbUnusedNaiveMain
#include "net/tools/naive/naive_proxy_bin.cc"
#undef main

namespace {

constexpr size_t kMaxChunk = 64 * 1024;
// Data queued per tunnel in each direction: read ahead while the caller is busy,
// and written behind it. Reads pause and writes wait when it is full.
constexpr size_t kQueueLimit = 256 * 1024;
// A closed tunnel still sends what was queued, for at most this long.
constexpr base::TimeDelta kLingerLimit = base::Seconds(30);
constexpr base::TimeDelta kAckCheckPeriod = base::Milliseconds(5);
// Bytes cnb_write has copied that the network thread has not taken in yet, over
// all streams. The per-stream queue limit only applies once a write reaches the
// network thread; this bounds the copies posted to it before that. A write past
// it fails at once with ERR_INSUFFICIENT_RESOURCES, without copying.
constexpr size_t kInFlightLimit = 16 * 1024 * 1024;

std::atomic<size_t> in_flight_bytes{0};

// A reserved share of kInFlightLimit, given back exactly once: when the network
// thread takes the write in, or when the task carrying it is destroyed without
// running (the post failed, or the thread is gone).
class InFlightBytes {
 public:
  // An empty reservation if `size` more bytes do not fit.
  static InFlightBytes Reserve(size_t size) {
    size_t current = in_flight_bytes.load(std::memory_order_relaxed);
    do {
      if (size > kInFlightLimit - current) {
        return InFlightBytes();
      }
    } while (!in_flight_bytes.compare_exchange_weak(
        current, current + size, std::memory_order_relaxed));
    return InFlightBytes(size);
  }

  InFlightBytes() = default;
  InFlightBytes(InFlightBytes&& other) noexcept
      : size_(std::exchange(other.size_, 0)) {}
  InFlightBytes& operator=(InFlightBytes&& other) noexcept {
    if (this != &other) {
      Release();
      size_ = std::exchange(other.size_, 0);
    }
    return *this;
  }
  ~InFlightBytes() { Release(); }

  explicit operator bool() const { return size_ != 0; }

  void Release() {
    if (const size_t size = std::exchange(size_, 0)) {
      in_flight_bytes.fetch_sub(size, std::memory_order_relaxed);
    }
  }

 private:
  explicit InFlightBytes(size_t size) : size_(size) {}
  size_t size_ = 0;
};

// The caller's `host` as a canonical URL host, canonicalized the way
// NaiveConnection canonicalizes its destinations (CanonicalizeHost on the
// host's URL form): a domain name, an IPv4 address, or an IPv6 address with or
// without brackets ("::1", "[::1]"). Returns "" for anything else, such as a
// host with user info, a port, a path, a query, a fragment or whitespace, so
// none of it can reach the URL the endpoint is built from.
std::string CanonicalHost(std::string_view host) {
  std::string_view literal = host;
  const bool bracketed =
      literal.size() >= 2 && literal.front() == '[' && literal.back() == ']';
  if (bracketed) {
    literal = literal.substr(1, literal.size() - 2);
  }
  const bool ipv6 = literal.find(':') != std::string_view::npos;
  if (bracketed && !ipv6) {
    return std::string();  // Only IPv6 addresses go in brackets.
  }
  if (ipv6) {
    // An IPv6 literal and nothing else: no port, zone or other suffix.
    const auto address = net::IPAddress::FromIPLiteral(literal);
    if (!address || !address->IsIPv6()) {
      return std::string();
    }
  } else if (literal.empty() ||
             std::any_of(literal.begin(), literal.end(), [](char c) {
               const auto byte = static_cast<unsigned char>(c);
               return byte <= 0x20 || byte == 0x7f ||
                      std::strchr("@/\\?#%[]", c) != nullptr;
             })) {
    return std::string();
  }
  url::CanonHostInfo info;
  std::string canonical = net::CanonicalizeHost(
      ipv6 ? base::StrCat({"[", literal, "]"}) : std::string(literal), &info);
  if (canonical.empty() || info.family == url::CanonHostInfo::BROKEN ||
      (info.family == url::CanonHostInfo::IPV6) != ipv6) {
    return std::string();
  }
  return canonical;
}

// A canonical URL host as HostPortPair and the host resolver take it: IPv6
// addresses without brackets.
std::string HostForPair(std::string_view canonical) {
  if (canonical.size() >= 2 && canonical.front() == '[') {
    canonical = canonical.substr(1, canonical.size() - 2);
  }
  return std::string(canonical);
}

struct Completion {
  cnb_done callback = nullptr;
  void* context = nullptr;

  void Complete(int result, const char* data = nullptr) {
    if (auto cb = std::exchange(callback, nullptr)) {
      cb(context, result, data);
    }
  }
};

// How long the tunnels wait for the page visit that opens a connection. The
// visit goes on behind them after that.
constexpr base::TimeDelta kVisitLimit = base::Seconds(5);
// Chromium advertises 15 MiB per QUIC connection and 6 MiB per stream, so a
// connection has room for two tunnels whose caller stopped reading.
constexpr size_t kStalledLimit = 2;
// What an HTTP/2 connection may hold for tunnels that are being read.
constexpr int kPassingLimit = 4 * 1024 * 1024;
// Servers commonly allow 100 streams per connection; Chromium leaves tunnels
// past that waiting for another to end. The rest is for the page requests.
constexpr size_t kTunnelLimit = 80;
// NaiveProxy closes connections without streams this often.
constexpr base::TimeDelta kIdleCheckPeriod = base::Minutes(1);

// One connection to an HTTP/2 or HTTP/3 proxy, used the way NaiveProxy uses its
// own (NaiveProxy::DoAcceptComplete, with the default of one connection): it
// starts with a visit to the proxy's web site, as a browser's would, and
// carries every tunnel, each beside another request for a part of that page.
// After NaiveProxy's `tunnel_timeout` new tunnels go to a new connection.
//
// What NaiveProxy does not do: tunnels that find the connection gone wait for a
// new one and its visit, rather than each making their own. And there is a
// second connection for new tunnels while the first has kTunnelLimit of them,
// or while callers that stopped reading leave the rest little of its receive
// window (HasWindow).
struct ProxySession {
  // Chromium keeps the connections of different keys apart
  // (PartitionConnectionsByNetworkIsolationKey is enabled below).
  net::NetworkAnonymizationKey key;
  base::TimeTicks deadline;
  std::unique_ptr<net::PreambleGetter> visit;  // Refers to `key`.
  uint64_t visits = 0;     // Tells the callbacks of one visit from another's.
  bool visiting = false;   // Tunnels wait for the visit.
  bool visited = false;    // It is done, and no tunnel has followed it yet.
  bool plain = false;      // The proxy speaks HTTP/1.1: a connection per tunnel.
  uint64_t first = 0;      // The tunnel making the connection, if no visit did.
  std::deque<uint64_t> waiting;
  size_t tunnels = 0;
};

struct Tunnel {
  uint64_t session = 0;  // Its key in Runtime::sessions_; 0 without one.
  url::SchemeHostPort endpoint;
  // Proxy tunnels: padding wraps the socket held by handle and must be
  // destroyed first (members are destroyed in reverse order).
  net::ClientSocketHandle handle;
  std::unique_ptr<net::NaivePaddingSocket> socket;
  // Direct TLS connections: resolve, then TCP, then Chrome's TLS on top.
  std::unique_ptr<net::HostResolver::ResolveHostRequest> resolve;
  std::unique_ptr<net::StreamSocket> transport;
  std::unique_ptr<net::StreamSocket> direct;
  // Write queue: a write completes once accepted into `outgoing`; Chromium
  // sends the queue behind it, one buffer at a time. A write that does not fit
  // waits in `pending_write` (not sent) until there is room.
  std::deque<scoped_refptr<net::IOBufferWithSize>> outgoing;
  size_t outgoing_bytes = 0;
  scoped_refptr<net::IOBufferWithSize> pending_write;
  scoped_refptr<net::DrainableIOBuffer> sending;
  bool send_pending = false;
  int send_error = 0;
  bool closing = false;
  // End of the write side, sent behind everything in `outgoing`.
  bool finishing = false;
  bool finish_sent = false;
  int finish_result = 1;  // 1: not finished; 0: finished; negative: net error.
  // Read pump: socket reads run ahead into `queued`; a caller's read takes up to
  // `read_size` bytes of it in one callback, often several TLS records.
  scoped_refptr<net::IOBufferWithSize> pump_buffer;
  std::string queued;
  size_t queued_offset = 0;
  size_t read_size = 0;
  bool pumping = false;
  int pump_end = 1;  // 1: reading; 0: EOF; negative: net error.
  Completion open;
  Completion read;
  Completion write;
  Completion finish;
};

class Runtime {
 public:
  Runtime() : io_thread_("chromium_net_bridge") {
    static const char* argv[] = {"chromium-net-bridge"};
    base::CommandLine::Init(1, argv);
    base::FeatureList::InitInstance(
        "PartitionConnectionsByNetworkIsolationKey,"
#if BUILDFLAG(IS_LINUX) || BUILDFLAG(IS_CHROMEOS) || BUILDFLAG(IS_ANDROID)
        // Only UDPSocketPosix batches reads (recvmmsg, with UDP_GRO when
        // EnableUdpGro is on), and only on these platforms. Other POSIX
        // systems fall back to one RecvFrom per call, and UDPSocketWin's
        // ReadMultiple is NOTREACHED(): enabling it there kills the process
        // as soon as a QUIC session starts reading.
        "QuicUseReadMultiple,EnableUdpGro,"
#endif
        "IgnoreQuicCryptoConfigMemoryPressure", "");
    base::ThreadPoolInstance::CreateAndStartWithDefaultParams(
        "chromium_net_bridge");
    url::AddStandardScheme("quic",
                           url::SCHEME_WITH_HOST_PORT_AND_USER_INFORMATION);
    // As naive_proxy_bin.cc sets them. Tunnels ignore these limits but count
    // towards them, and the page requests obey them.
    using Pools = net::ClientSocketPoolManager;
    constexpr auto kPool = net::HttpNetworkSession::SocketPoolType::kNormal;
    Pools::set_socket_soft_cap_per_pool_for_test(
        kPool, kDefaultMaxSocketsPerPool * kExpectedMaxUsers);
    Pools::set_max_sockets_per_proxy_chain(
        kPool, kDefaultMaxSocketsPerPool * kExpectedMaxUsers);
    Pools::set_max_sockets_per_group_for_test(
        kPool, kDefaultMaxSocketsPerGroup * kExpectedMaxUsers);
    running_ = io_thread_.StartWithOptions(
        base::Thread::Options(base::MessagePumpType::IO, 0));
  }

  // All contexts and sockets are obtained and operated on the Chromium thread.
  bool Start(std::string proxy, std::string rules) {
    if (!running_) {
      return false;
    }
    base::WaitableEvent ready;
    bool configured = false;
    if (!io_thread_.task_runner()->PostTask(
            FROM_HERE,
            base::BindOnce(
                [](Runtime* self, std::string proxy, std::string rules,
                   base::WaitableEvent* ready, bool* configured) {
                  *configured = self->Configure(std::move(proxy), std::move(rules));
                  ready->Signal();
                },
                base::Unretained(this), std::move(proxy), std::move(rules),
                base::Unretained(&ready), base::Unretained(&configured)))) {
      return false;
    }
    ready.Wait();
    return configured;
  }

  template <typename Method, typename... Args>
  bool Post(Method method, Args&&... args) {
    return io_thread_.task_runner()->PostTask(
        FROM_HERE, base::BindOnce(method, base::Unretained(this),
                                  std::forward<Args>(args)...));
  }

  // `host` comes from CanonicalHost(), so like NaiveConnection the endpoint is
  // built from its parts and never parsed out of a URL string.
  void Open(uint64_t id, std::string host, uint16_t port, Completion done) {
    if (!context_ || !port) {
      done.Complete(net::ERR_INVALID_ARGUMENT);
      return;
    }
    url::SchemeHostPort endpoint("http", std::move(host), port,
                                 url::SchemeHostPort::ALREADY_CANONICALIZED);
    if (!endpoint.IsValid()) {
      done.Complete(net::ERR_ADDRESS_INVALID);
      return;
    }
    if (endpoint.host() == "preamble") {
      // NaiveProxy's name for its page visits, which no tunnel may pass for.
      done.Complete(net::ERR_NAME_NOT_RESOLVED);
      return;
    }
    auto tunnel = std::make_unique<Tunnel>();
    tunnel->open = done;
    tunnel->endpoint = std::move(endpoint);
    auto* raw = tunnel.get();
    tunnels_.emplace(id, std::move(tunnel));
    if (!ProxyServer().is_secure_http_like()) {
      Connect(id, net::NetworkAnonymizationKey());
      return;
    }
    const uint64_t session_id = PickSession();
    auto& session = sessions_.at(session_id);
    raw->session = session_id;
    ++session.tunnels;
    session.waiting.push_back(id);
    if (!session.plain && !session.visiting && !session.first &&
        !HasConnection(session)) {
      Visit(session_id);
    }
    Admit(session_id);
  }

  void Read(uint64_t id, size_t size, Completion done) {
    auto* tunnel = Find(id);
    if (!tunnel || tunnel->closing || !(tunnel->socket || tunnel->direct) ||
        tunnel->read.callback) {
      done.Complete(net::ERR_INVALID_ARGUMENT);
      return;
    }
    tunnel->read = done;
    tunnel->read_size = size;
    Deliver(tunnel);
    Pump(id);
  }

  void Write(uint64_t id, scoped_refptr<net::IOBufferWithSize> buffer,
             InFlightBytes in_flight, Completion done) {
    // Taken in: from here the stream's own queue limit bounds the buffer.
    in_flight.Release();
    auto* tunnel = Find(id);
    if (!tunnel || tunnel->closing || !(tunnel->socket || tunnel->direct) ||
        tunnel->write.callback) {
      done.Complete(net::ERR_INVALID_ARGUMENT);
      return;
    }
    if (tunnel->send_error || tunnel->finishing) {
      done.Complete(tunnel->send_error ? tunnel->send_error
                                       : net::ERR_SOCKET_NOT_CONNECTED);
      return;
    }
    const size_t size = buffer->size();
    if (tunnel->outgoing.empty() || tunnel->outgoing_bytes + size <= kQueueLimit) {
      Accept(tunnel, std::move(buffer));
      done.Complete(static_cast<int>(size));
    } else {
      tunnel->pending_write = std::move(buffer);
      tunnel->write = done;
    }
    Send(id);
  }

  void ShutdownWrite(uint64_t id, Completion done) {
    auto* tunnel = Find(id);
    if (!tunnel || tunnel->closing || !(tunnel->socket || tunnel->direct) ||
        tunnel->write.callback || tunnel->finish.callback) {
      done.Complete(net::ERR_INVALID_ARGUMENT);
      return;
    }
    if (tunnel->finishing) {
      done.Complete(tunnel->finish_result);
      return;
    }
    tunnel->finishing = true;
    tunnel->finish = done;
    Send(id);
  }

  // Like closing a socket: accepted writes, and the end of the write side if it
  // was asked for, still go out (for up to kLingerLimit); a write still waiting
  // for room is dropped and reported ERR_ABORTED; everything else ends now.
  void Close(uint64_t id) {
    auto* tunnel = Find(id);
    if (!tunnel || tunnel->closing) {
      return;
    }
    tunnel->pending_write.reset();
    tunnel->open.Complete(net::ERR_ABORTED);
    tunnel->read.Complete(net::ERR_ABORTED);
    tunnel->write.Complete(net::ERR_ABORTED);
    tunnel->finish.Complete(net::ERR_ABORTED);
    const bool unsent = !tunnel->outgoing.empty() ||
                        (tunnel->finishing && tunnel->finish_result > 0);
    if ((unsent || HasUnacked(*tunnel)) && !tunnel->send_error &&
        (tunnel->socket || tunnel->direct)) {
      tunnel->closing = true;
      io_thread_.task_runner()->PostDelayedTask(
          FROM_HERE,
          base::BindOnce(&Runtime::Destroy, base::Unretained(this), id),
          kLingerLimit);
      if (!unsent) {
        Leave(id);
      }
      return;
    }
    Destroy(id);
  }

  static bool HasUnacked(const Tunnel& tunnel) {
    return net::cnb::HasUnacked(tunnel.handle.socket());
  }

  // Destroy a closing tunnel that has sent everything, once that has arrived.
  void Leave(uint64_t id) {
    auto* tunnel = Find(id);
    if (tunnel && !tunnel->send_error && HasUnacked(*tunnel)) {
      io_thread_.task_runner()->PostDelayedTask(
          FROM_HERE,
          base::BindOnce(&Runtime::Leave, base::Unretained(this), id),
          kAckCheckPeriod);
      return;
    }
    Destroy(id);
  }

  void Destroy(uint64_t id) {
    auto it = tunnels_.find(id);
    if (it == tunnels_.end()) {
      return;
    }
    auto tunnel = std::move(it->second);
    tunnels_.erase(it);
    tunnel->direct.reset();
    tunnel->transport.reset();
    tunnel->resolve.reset();
    tunnel->socket.reset();  // Disconnects the tunnel it wraps.
    // A tunnel connection must never go back to the socket pool as idle for
    // the next cnb_open to the same host:port, also when opening failed after
    // it connected (before it was wrapped). NaiveConnection disconnects too.
    if (auto* connection = tunnel->handle.socket()) {
      connection->Disconnect();
    }
    tunnel->handle.Reset();
    if (tunnel->session) {
      --sessions_.at(tunnel->session).tunnels;
      Settle(tunnel->session, id, net::ERR_ABORTED);
    }
    tunnel->open.Complete(net::ERR_ABORTED);
    tunnel->read.Complete(net::ERR_ABORTED);
    tunnel->write.Complete(net::ERR_ABORTED);
    tunnel->finish.Complete(net::ERR_ABORTED);
  }

  // A TLS connection straight to host:port using Chrome's TLS stack and the
  // same ALPN/ALPS settings Chrome uses for HTTPS, verifying `sni`. `host` is
  // canonical (CanonicalHost), without brackets around IPv6 addresses.
  void OpenTls(uint64_t id, std::string host, uint16_t port, std::string sni,
               Completion done) {
    if (!context_ || !port) {
      done.Complete(net::ERR_INVALID_ARGUMENT);
      return;
    }
    auto tunnel = std::make_unique<Tunnel>();
    tunnel->open = done;
    auto* raw = tunnel.get();
    tunnels_.emplace(id, std::move(tunnel));
    raw->resolve = Session()->host_resolver()->CreateRequest(
        net::HostPortPair(host, port), net::NetworkAnonymizationKey(),
        net::handles::kInvalidNetworkHandle, net::NetLogWithSource(),
        std::nullopt);
    // Copied, not moved: a synchronous result below still needs `sni`.
    const int result = raw->resolve->Start(base::BindOnce(
        &Runtime::Resolved, base::Unretained(this), id, sni, port));
    if (result != net::ERR_IO_PENDING) {
      Resolved(id, sni, port, result);
    }
  }

 private:
  net::HttpNetworkSession* Session() {
    return context_->http_transaction_factory()->GetSession();
  }

  const net::ProxyServer& ProxyServer() const {
    return config_.proxy_chains.front().Last();
  }

  // The HTTP/2 connection, if it is up and takes streams.
  base::WeakPtr<net::SpdySession> FindSpdySession(const ProxySession& session) {
    return Session()->spdy_session_pool()->FindAvailableSession(
        net::SpdySessionKey(ProxyServer().host_port_pair(),
                            net::PRIVACY_MODE_DISABLED,
                            config_.proxy_chains.front().SplitLast().first,
                            net::SessionUsage::kProxy, net::SocketTag(),
                            session.key, net::SecureDnsPolicy::kDisable,
                            /*disable_cert_verification_network_fetches=*/true,
                            net::handles::kInvalidNetworkHandle),
        /*enable_ip_based_pooling_for_h2=*/false, /*is_websocket=*/false,
        net_log_);
  }

  // Whether the connection is up and takes streams (the opposite of
  // NaiveProxy::WillCreateSession).
  bool HasConnection(const ProxySession& session) {
    const net::ProxyServer& server = ProxyServer();
    if (server.is_quic()) {
      return Session()->quic_session_pool()->CanUseExistingSession(
          net::QuicSessionKey(
              server.host_port_pair(), net::PRIVACY_MODE_DISABLED,
              config_.proxy_chains.front().SplitLast().first,
              net::SessionUsage::kProxy, net::SocketTag(), session.key,
              net::SecureDnsPolicy::kDisable, /*require_dns_https_alpn=*/false,
              /*disable_cert_verification_network_fetches=*/true,
              net::handles::kInvalidNetworkHandle),
          url::SchemeHostPort("https", server.GetHost(), server.GetPort(),
                              url::SchemeHostPort::ALREADY_CANONICALIZED));
    }
    return !!FindSpdySession(session);
  }

  // Whether the connection can bring a new tunnel its data, beside those whose
  // caller reads slowly or not at all.
  bool HasWindow(uint64_t session_id) {
    if (!ProxyServer().is_quic()) {
      const auto connection = FindSpdySession(sessions_.at(session_id));
      if (!connection) {
        return true;  // A new one will have it.
      }
      // Chromium grants the peer more once half of the window has been read, or
      // five seconds after the last time. With less than half to go round, a
      // fast download can use it up before either, and nothing comes any more.
      // naive_proxy_bin.cc gives a tunnel half of the window at most, so it
      // takes two unread ones to get here, never one.
      const int limit = static_cast<int>(
          Session()->params().spdy_session_max_recv_window_size);
      const int left = connection->GetInfoAsValue()
                           .FindInt("recv_window_size")
                           .value_or(limit);
      return left >= limit / 2 - kPassingLimit;
    }
    return static_cast<size_t>(std::count_if(
               tunnels_.begin(), tunnels_.end(), [&](const auto& entry) {
                 const Tunnel& tunnel = *entry.second;
                 return tunnel.session == session_id && tunnel.pump_end > 0 &&
                        tunnel.queued.size() - tunnel.queued_offset >=
                            kQueueLimit;
               })) < kStalledLimit;
  }

  bool HasRoom(uint64_t session_id) {
    return sessions_.at(session_id).tunnels < kTunnelLimit &&
           HasWindow(session_id);
  }

  // The connection for a new tunnel, which may not be up yet.
  uint64_t PickSession() {
    const auto now = base::TimeTicks::Now();
    for (auto it = sessions_.begin(); it != sessions_.end();) {
      if (now <= it->second.deadline) {
        ++it;
      } else if (it->second.tunnels) {
        it->second.visit.reset();  // Only its open tunnels are left.
        ++it;
      } else {
        it = sessions_.erase(it);
      }
    }
    for (const auto& [id, session] : sessions_) {
      if (now <= session.deadline && HasRoom(id)) {
        return id;
      }
    }
    const uint64_t id = ++last_session_;
    auto& session = sessions_[id];
    if (id > 1) {
      session.key = net::NetworkAnonymizationKey::CreateTransient();
    }
    session.deadline = now + base::Seconds(config_.tunnel_timeout);
    return id;
  }

  void Visit(uint64_t session_id) {
    auto& session = sessions_.at(session_id);
    session.visiting = true;
    const uint64_t visit = ++session.visits;
    session.visit = std::make_unique<net::PreambleGetter>(
        proxy_, Session(), session.key, net_log_);
    const int result = session.visit->Start(base::BindRepeating(
        &Runtime::Visited, base::Unretained(this), session_id, visit));
    if (result != net::ERR_IO_PENDING) {
      Visited(session_id, visit, result);
      return;
    }
    io_thread_.task_runner()->PostDelayedTask(
        FROM_HERE,
        base::BindOnce(&Runtime::Visited, base::Unretained(this), session_id,
                       visit, net::ERR_IO_PENDING),
        kVisitLimit);
  }

  // The visit is over, or has taken kVisitLimit (ERR_IO_PENDING). Like in
  // NaiveProxy, tunnels go ahead whether or not it succeeded.
  void Visited(uint64_t session_id, uint64_t visit, int result) {
    auto it = sessions_.find(session_id);
    if (it == sessions_.end() || !it->second.visiting ||
        it->second.visits != visit) {
      return;
    }
    if (result == net::ERR_IO_PENDING && !HasConnection(it->second)) {
      // Still connecting. A tunnel would only start a second connection.
      io_thread_.task_runner()->PostDelayedTask(
          FROM_HERE,
          base::BindOnce(&Runtime::Visited, base::Unretained(this), session_id,
                         visit, result),
          base::Seconds(1));
      return;
    }
    it->second.visiting = false;
    it->second.visited = true;
    // May run inside the visit, which the tunnels below can restart.
    Post(&Runtime::Admit, session_id);
  }

  // Connect the waiting tunnels: all of them once there is a connection, else
  // one, to make it.
  void Admit(uint64_t session_id) {
    while (true) {
      auto it = sessions_.find(session_id);
      if (it == sessions_.end() || it->second.visiting ||
          it->second.waiting.empty()) {
        return;
      }
      auto& session = it->second;
      const bool up = !session.plain && HasConnection(session);
      if (!up && !session.plain && session.first) {
        return;
      }
      const uint64_t id = session.waiting.front();
      session.waiting.pop_front();
      if (!Find(id)) {
        continue;
      }
      if (!std::exchange(session.visited, false) && up && session.visit) {
        session.visit->StartOne();
      }
      if (!up) {
        session.first = id;
      }
      Connect(id, session.key);
    }
  }

  // `id` is open, or failed: those waiting for the connection it makes go on.
  void Settle(uint64_t session_id, uint64_t id, int result) {
    auto it = sessions_.find(session_id);
    if (it == sessions_.end() || it->second.first != id) {
      return;
    }
    it->second.first = 0;
    if (result == net::OK && !HasConnection(it->second)) {
      it->second.plain = true;
    }
    Post(&Runtime::Admit, session_id);
  }

  void Connect(uint64_t id, const net::NetworkAnonymizationKey& key) {
    auto* tunnel = Find(id);
    const int result = net::InitSocketHandleForHttpRequest(
        tunnel->endpoint, net::LOAD_IGNORE_LIMITS, net::MAXIMUM_PRIORITY,
        Session(), proxy_, {}, net::PRIVACY_MODE_DISABLED, key,
        net::SecureDnsPolicy::kDisable, net::SocketTag(),
        net::handles::kInvalidNetworkHandle, net_log_, &tunnel->handle,
        base::BindOnce(&Runtime::Opened, base::Unretained(this), id),
        net::ClientSocketPool::ProxyAuthCallback());
    if (result != net::ERR_IO_PENDING) {
      Opened(id, result);
    }
  }

  void Fail(uint64_t id, int result) {
    if (auto* tunnel = Find(id)) {
      tunnel->open.Complete(result);
    }
    Close(id);
  }

  void Resolved(uint64_t id, std::string sni, uint16_t port, int result) {
    auto* tunnel = Find(id);
    if (!tunnel) {
      return;
    }
    if (result != net::OK) {
      Fail(id, result);
      return;
    }
    tunnel->transport =
        net::ClientSocketFactory::GetDefaultFactory()->CreateTransportClientSocket(
            tunnel->resolve->GetAddressResults(),
            net::handles::kInvalidNetworkHandle, nullptr, nullptr,
            net::NetLog::Get(), net::NetLogSource());
    result = tunnel->transport->Connect(base::BindOnce(
        &Runtime::TcpConnected, base::Unretained(this), id, sni, port));
    if (result != net::ERR_IO_PENDING) {
      TcpConnected(id, std::move(sni), port, result);
    }
  }

  void TcpConnected(uint64_t id, std::string sni, uint16_t port, int result) {
    auto* tunnel = Find(id);
    if (!tunnel) {
      return;
    }
    if (result != net::OK) {
      Fail(id, result);
      return;
    }
    auto* session = Session();
    net::SSLConfig ssl_config;
    ssl_config.alpn_protos = session->GetAlpnProtos();
    ssl_config.application_settings = session->GetApplicationSettings();
    ssl_config.privacy_mode = net::PRIVACY_MODE_DISABLED;
    // As SSLConnectJob does, for the same ClientHello.
    const net::SSLContextConfig& context = session->ssl_client_context()->config();
    if (context.ShouldAdvertiseTrustAnchorIDs()) {
      ssl_config.trust_anchor_ids = context.SelectAllTrustAnchorIDs();
    }
    ssl_config.server_padding_to_request = context.RequestServerPadding();
    tunnel->direct =
        net::ClientSocketFactory::GetDefaultFactory()->CreateSSLClientSocket(
            session->ssl_client_context(), std::move(tunnel->transport),
            net::HostPortPair(sni, port), ssl_config);
    result = tunnel->direct->Connect(
        base::BindOnce(&Runtime::TlsConnected, base::Unretained(this), id));
    if (result != net::ERR_IO_PENDING) {
      TlsConnected(id, result);
    }
  }

  void TlsConnected(uint64_t id, int result) {
    if (result != net::OK) {
      Fail(id, result);
      return;
    }
    if (auto* tunnel = Find(id)) {
      tunnel->resolve.reset();
      tunnel->open.Complete(net::OK);
    }
  }

  // Runs on the network thread. Nothing is kept unless everything succeeds, so
  // a failed start can be retried with other arguments.
  bool Configure(std::string proxy, std::string rules) {
    base::DictValue settings;
    settings.Set("proxy", std::move(proxy));
    settings.Set("host-resolver-rules", std::move(rules));
    net::NaiveConfig config;
    if (!config.Parse(settings) || config.proxy_chains.size() != 1 ||
        config.proxy_chains.front().is_direct()) {
      return false;
    }
    auto* log = net::NetLog::Get();
    auto cert_context = net::BuildCertURLRequestContext(log);
    // Same conditions as naive_proxy_bin.cc: only verifiers that use a network
    // fetcher get one. Elsewhere (the system verifier on Mac without the
    // Chrome Root Store) it would be dropped, and a fetcher destroyed without
    // Shutdown() hits a DCHECK.
    scoped_refptr<net::CertNetFetcherURLRequest> cert_fetcher;
#if BUILDFLAG(CHROME_ROOT_STORE_SUPPORTED) || BUILDFLAG(IS_FUCHSIA) || \
    BUILDFLAG(IS_LINUX) || BUILDFLAG(IS_CHROMEOS) || BUILDFLAG(IS_ANDROID)
    cert_fetcher = base::MakeRefCounted<net::CertNetFetcherURLRequest>();
    cert_fetcher->SetURLRequestContext(cert_context.get());
#endif
    auto context = net::BuildURLRequestContext(config, cert_fetcher, log);
    if (!context) {
      // The fetcher refers to cert_context; detach it before both go away.
      if (cert_fetcher) {
        cert_fetcher->Shutdown();
      }
      return false;
    }
    config_ = std::move(config);
    cert_context_ = std::move(cert_context);
    cert_fetcher_ = std::move(cert_fetcher);
    context_ = std::move(context);
    proxy_.UseProxyChain(config_.proxy_chains.front());
    proxy_.set_traffic_annotation(
        net::MutableNetworkTrafficAnnotationTag(kTrafficAnnotation));
    net_log_ = net::NetLogWithSource::Make(log, net::NetLogSourceType::NONE);
    idle_timer_.Start(FROM_HERE, kIdleCheckPeriod,
                      base::BindRepeating(
                          [](Runtime* self) {
                            self->Session()->CloseIdleConnections("Idle");
                          },
                          base::Unretained(this)));
    return true;
  }

  Tunnel* Find(uint64_t id) {
    auto it = tunnels_.find(id);
    return it == tunnels_.end() ? nullptr : it->second.get();
  }

  void Opened(uint64_t id, int result) {
    auto* tunnel = Find(id);
    if (!tunnel) {
      return;
    }
    if (result == net::OK) {
      auto* delegate =
          static_cast<net::NaiveProxyDelegate*>(context_->proxy_delegate());
      auto padding =
          delegate->GetProxyChainPaddingType(config_.proxy_chains.front());
      if (padding && tunnel->handle.socket()) {
        tunnel->socket = std::make_unique<net::NaivePaddingSocket>(
            tunnel->handle.socket(), *padding, net::kServer);
      } else {
        result = net::ERR_FAILED;
      }
    }
    if (tunnel->session) {
      Settle(tunnel->session, id, result);
    }
    tunnel->open.Complete(result);
    if (result != net::OK) {
      Close(id);
    }
  }

  // Keep one socket read in flight while the queue has room.
  void Pump(uint64_t id) {
    while (auto* tunnel = Find(id)) {
      if (tunnel->closing || tunnel->pumping || tunnel->pump_end <= 0 ||
          tunnel->queued.size() - tunnel->queued_offset >= kQueueLimit) {
        return;
      }
      const size_t room =
          kQueueLimit - (tunnel->queued.size() - tunnel->queued_offset);
      const int chunk = static_cast<int>(std::min(kMaxChunk, room));
      tunnel->pump_buffer = base::MakeRefCounted<net::IOBufferWithSize>(chunk);
      auto callback = base::BindOnce(&Runtime::Pumped, base::Unretained(this), id);
      const int result =
          tunnel->direct
              ? tunnel->direct->Read(tunnel->pump_buffer.get(), chunk,
                                     std::move(callback))
              : tunnel->socket->Read(tunnel->pump_buffer.get(), chunk,
                                     std::move(callback));
      if (result == net::ERR_IO_PENDING) {
        tunnel->pumping = true;
        return;
      }
      Store(tunnel, result);
      Deliver(tunnel);
    }
  }

  void Pumped(uint64_t id, int result) {
    if (auto* tunnel = Find(id)) {
      tunnel->pumping = false;
      if (tunnel->closing) {
        tunnel->pump_buffer.reset();  // Nobody will read it.
        return;
      }
      Store(tunnel, result);
      Deliver(tunnel);
      Pump(id);
    }
  }

  static void Store(Tunnel* tunnel, int result) {
    if (result > 0) {
      if (tunnel->queued_offset > 0 &&
          tunnel->queued_offset * 2 >= tunnel->queued.size()) {
        tunnel->queued.erase(0, tunnel->queued_offset);
        tunnel->queued_offset = 0;
      }
      tunnel->queued.append(tunnel->pump_buffer->data(), result);
    } else {
      tunnel->pump_end = result;
    }
    tunnel->pump_buffer.reset();
  }

  // Complete a waiting read with queued data, or the end of the stream.
  static void Deliver(Tunnel* tunnel) {
    if (!tunnel->read.callback) {
      return;
    }
    const size_t available = tunnel->queued.size() - tunnel->queued_offset;
    if (available > 0) {
      const size_t size = std::min(available, tunnel->read_size);
      // The caller copies the bytes before the callback returns.
      tunnel->read.Complete(static_cast<int>(size),
                            tunnel->queued.data() + tunnel->queued_offset);
      tunnel->queued_offset += size;
      if (tunnel->queued_offset == tunnel->queued.size()) {
        tunnel->queued.clear();
        tunnel->queued_offset = 0;
      }
    } else if (tunnel->pump_end <= 0) {
      tunnel->read.Complete(tunnel->pump_end);
    }
  }

  // Send queued buffers, one socket write in flight at a time.
  void Send(uint64_t id) {
    while (auto* tunnel = Find(id)) {
      if (tunnel->send_pending) {
        return;
      }
      if (tunnel->outgoing.empty() || tunnel->send_error) {
        if (tunnel->finishing && tunnel->finish_result > 0) {
          if (tunnel->send_error) {
            Finished(id, tunnel->send_error);
          } else if (!std::exchange(tunnel->finish_sent, true)) {
            // Padding frames are complete here, so this goes to the socket
            // below the padding.
            const int result = net::cnb::ShutdownWrite(
                tunnel->direct ? tunnel->direct.get() : tunnel->handle.socket(),
                base::BindOnce(&Runtime::Finished, base::Unretained(this), id));
            if (result != net::ERR_IO_PENDING) {
              Finished(id, result);
            }
          }
          return;
        }
        if (tunnel->closing) {
          Leave(id);
        }
        return;
      }
      if (!tunnel->sending) {
        auto& front = tunnel->outgoing.front();
        tunnel->sending = base::MakeRefCounted<net::DrainableIOBuffer>(
            front, static_cast<size_t>(front->size()));
      }
      auto callback = base::BindOnce(&Runtime::Sent, base::Unretained(this), id);
      const int remaining = tunnel->sending->BytesRemaining();
      const int result =
          tunnel->direct
              ? tunnel->direct->Write(tunnel->sending.get(), remaining,
                                      std::move(callback), kTrafficAnnotation)
              : tunnel->socket->Write(tunnel->sending.get(), remaining,
                                      std::move(callback), kTrafficAnnotation);
      if (result == net::ERR_IO_PENDING) {
        tunnel->send_pending = true;
        return;
      }
      Consumed(tunnel, result);
    }
  }

  // May run inside the socket, which must outlive the call.
  void Finished(uint64_t id, int result) {
    auto* tunnel = Find(id);
    if (!tunnel || tunnel->finish_result <= 0) {
      return;
    }
    tunnel->finish_result = result;
    tunnel->finish.Complete(result);
    if (tunnel->closing) {
      Post(&Runtime::Leave, id);
    }
  }

  void Sent(uint64_t id, int result) {
    if (auto* tunnel = Find(id)) {
      tunnel->send_pending = false;
      Consumed(tunnel, result);
      Send(id);
    }
  }

  static void Consumed(Tunnel* tunnel, int result) {
    if (result <= 0) {
      tunnel->send_error = result < 0 ? result : net::ERR_CONNECTION_CLOSED;
      tunnel->sending.reset();
      tunnel->outgoing.clear();
      tunnel->outgoing_bytes = 0;
      tunnel->pending_write.reset();
      tunnel->write.Complete(tunnel->send_error);
      return;
    }
    tunnel->sending->DidConsume(result);
    tunnel->outgoing_bytes -= result;
    if (tunnel->sending->BytesRemaining() == 0) {
      tunnel->sending.reset();
      tunnel->outgoing.pop_front();
    }
    if (tunnel->pending_write &&
        tunnel->outgoing_bytes + tunnel->pending_write->size() <= kQueueLimit) {
      const int size = tunnel->pending_write->size();
      Accept(tunnel, std::move(tunnel->pending_write));
      tunnel->write.Complete(size);
    }
  }

  static void Accept(Tunnel* tunnel, scoped_refptr<net::IOBufferWithSize> buffer) {
    tunnel->outgoing_bytes += buffer->size();
    tunnel->outgoing.push_back(std::move(buffer));
  }

  base::AtExitManager at_exit_;
  base::Thread io_thread_;
  bool running_;
  net::NaiveConfig config_;
  std::unique_ptr<net::URLRequestContext> cert_context_;
  scoped_refptr<net::CertNetFetcherURLRequest> cert_fetcher_;
  std::unique_ptr<net::URLRequestContext> context_;
  net::ProxyInfo proxy_;
  net::NetLogWithSource net_log_;
  base::RepeatingTimer idle_timer_;
  std::map<uint64_t, ProxySession> sessions_;
  uint64_t last_session_ = 0;
  std::map<uint64_t, std::unique_ptr<Tunnel>> tunnels_;
};

std::atomic<Runtime*> runtime{nullptr};
std::atomic<uint64_t> next_id{1};

// Serializes cnb_start and cnb_set_option, so the start that wins sees every
// option set before it and none set after.
base::Lock& StartLock() {
  static base::NoDestructor<base::Lock> lock;
  return *lock;
}

// Options from cnb_set_option, applied by cnb_start. Guarded by StartLock().
struct Options {
  std::optional<std::string> congestion_control;
};

Options& PendingOptions() {
  static base::NoDestructor<Options> options;
  return *options;
}

constexpr std::string_view kCongestionControls[] = {"cubic", "bbr", "bbr2"};

// QUICHE picks a connection's congestion controller from these flags when the
// connection is created (GetDefaultCongestionControlType: bbr_v2 first, then
// bbr, else CUBIC), so they are set before the runtime opens any. Set by name,
// which ignores unknown names: install_bridge.py refuses a source tree that
// lacks either flag.
void ApplyCongestionControl(std::string_view name) {
  net::SetQuicFlagByName("FLAGS_quiche_reloadable_flag_quic_default_to_bbr_v2",
                         name == "bbr2" ? "true" : "false");
  net::SetQuicFlagByName("FLAGS_quiche_reloadable_flag_quic_default_to_bbr",
                         name == "bbr" ? "true" : "false");
  if (name == "bbr2") {
    // Pairs of packets always go out together, as they do with CUBIC on all but
    // the slowest paths. BBR's estimate stays below this limit (1200) for as
    // long as there is little to send.
    SetQuicFlag(quic_lumpy_pacing_min_bandwidth_kbps, 0);
  }
}

}  // namespace

#define CNB_EXPORT extern "C" CNB_API

CNB_EXPORT uint32_t cnb_abi() {
  return CNB_ABI_VERSION;
}

CNB_EXPORT int cnb_start(const char* proxy, const char* rules) {
  if (!proxy) {
    return net::ERR_INVALID_ARGUMENT;
  }
  // Serialized: one configuration wins; a failed one leaves nothing behind.
  base::AutoLock guard(StartLock());
  static base::NoDestructor<Runtime> instance;
  if (runtime.load()) {
    return net::ERR_FAILED;
  }
  if (const auto& congestion_control = PendingOptions().congestion_control) {
    ApplyCongestionControl(*congestion_control);
  }
  if (!instance->Start(proxy, rules ? rules : "")) {
    return net::ERR_FAILED;
  }
  runtime.store(instance.get());
  return net::OK;
}

CNB_EXPORT int cnb_set_option(const char* name, const char* value) {
  if (!name || !value) {
    return net::ERR_INVALID_ARGUMENT;
  }
  const std::string_view key(name);
  const std::string_view setting(value);
  if (key != "quic_congestion_control" ||
      std::find(std::begin(kCongestionControls), std::end(kCongestionControls),
                setting) == std::end(kCongestionControls)) {
    return net::ERR_INVALID_ARGUMENT;
  }
  base::AutoLock guard(StartLock());
  if (runtime.load()) {
    return net::ERR_FAILED;
  }
  PendingOptions().congestion_control = std::string(setting);
  return net::OK;
}

CNB_EXPORT uint64_t cnb_open(const char* host, uint16_t port, cnb_done fn,
                             void* ctx) {
  Completion done{fn, ctx};
  std::string canonical = host ? CanonicalHost(host) : std::string();
  if (canonical.empty() || !port) {
    done.Complete(net::ERR_INVALID_ARGUMENT);
    return 0;
  }
  auto* engine = runtime.load();
  const uint64_t id = next_id.fetch_add(1);
  if (!engine ||
      !engine->Post(&Runtime::Open, id, std::move(canonical), port, done)) {
    done.Complete(net::ERR_FAILED);
    return 0;
  }
  return id;
}

CNB_EXPORT uint64_t cnb_open_tls(const char* host, uint16_t port,
                                 const char* sni, cnb_done fn, void* ctx) {
  Completion done{fn, ctx};
  const std::string canonical = host ? CanonicalHost(host) : std::string();
  if (canonical.empty() || !port) {
    done.Complete(net::ERR_INVALID_ARGUMENT);
    return 0;
  }
  std::string target = HostForPair(canonical);
  std::string name = sni ? std::string(sni) : target;
  auto* engine = runtime.load();
  const uint64_t id = next_id.fetch_add(1);
  if (!engine || !engine->Post(&Runtime::OpenTls, id, std::move(target), port,
                               std::move(name), done)) {
    done.Complete(net::ERR_FAILED);
    return 0;
  }
  return id;
}

CNB_EXPORT void cnb_read(uint64_t stream, size_t size, cnb_done fn, void* ctx) {
  Completion done{fn, ctx};
  auto* engine = runtime.load();
  if (!engine || size == 0 || size > kMaxChunk ||
      !engine->Post(&Runtime::Read, stream, size, done)) {
    done.Complete(net::ERR_INVALID_ARGUMENT);
  }
}

CNB_EXPORT void cnb_write(uint64_t stream, const char* data, size_t size,
                          cnb_done fn, void* ctx) {
  Completion done{fn, ctx};
  auto* engine = runtime.load();
  if (!engine || !data || size == 0 || size > kMaxChunk) {
    done.Complete(net::ERR_INVALID_ARGUMENT);
    return;
  }
  // Reserve before copying, so copies waiting for the network thread stay
  // bounded however fast callers write.
  auto in_flight = InFlightBytes::Reserve(size);
  if (!in_flight) {
    done.Complete(net::ERR_INSUFFICIENT_RESOURCES);
    return;
  }
  // The only copy of written data: straight into the buffer Chromium sends.
  auto buffer = base::MakeRefCounted<net::IOBufferWithSize>(size);
  std::memcpy(buffer->data(), data, size);
  // A failed post destroys the task with its copy of `done` uncalled and gives
  // the reservation back; the callback runs here instead.
  if (!engine->Post(&Runtime::Write, stream, std::move(buffer),
                    std::move(in_flight), done)) {
    done.Complete(net::ERR_INVALID_ARGUMENT);
  }
}

CNB_EXPORT void cnb_shutdown_write(uint64_t stream, cnb_done fn, void* ctx) {
  Completion done{fn, ctx};
  auto* engine = runtime.load();
  if (!engine || !engine->Post(&Runtime::ShutdownWrite, stream, done)) {
    done.Complete(net::ERR_INVALID_ARGUMENT);
  }
}

CNB_EXPORT void cnb_close(uint64_t stream) {
  if (auto* engine = runtime.load()) {
    engine->Post(&Runtime::Close, stream);
  }
}

// Earlier names, forwarding to the functions above.
CNB_EXPORT uint32_t trojan_net_abi() {
  return cnb_abi();
}
CNB_EXPORT int trojan_net_start(const char* proxy, const char* rules) {
  return cnb_start(proxy, rules);
}
CNB_EXPORT uint64_t trojan_net_open(const char* host, uint16_t port,
                                    trojan_net_done fn, void* ctx) {
  return cnb_open(host, port, fn, ctx);
}
CNB_EXPORT uint64_t trojan_net_open_tls(const char* host, uint16_t port,
                                        const char* sni, trojan_net_done fn,
                                        void* ctx) {
  return cnb_open_tls(host, port, sni, fn, ctx);
}
CNB_EXPORT void trojan_net_read(uint64_t stream, size_t size,
                                trojan_net_done fn, void* ctx) {
  cnb_read(stream, size, fn, ctx);
}
CNB_EXPORT void trojan_net_write(uint64_t stream, const char* data, size_t size,
                                 trojan_net_done fn, void* ctx) {
  cnb_write(stream, data, size, fn, ctx);
}
CNB_EXPORT void trojan_net_close(uint64_t stream) {
  cnb_close(stream);
}
