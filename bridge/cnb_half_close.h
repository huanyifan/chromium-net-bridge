// How to end a socket's write side, which Chromium's StreamSocket cannot do.
// half_close.py makes each socket type the bridge uses register itself here.
#ifndef NET_SOCKET_CNB_HALF_CLOSE_H_
#define NET_SOCKET_CNB_HALF_CLOSE_H_

#include <map>
#include <utility>

#include "base/functional/bind.h"
#include "base/functional/callback.h"
#include "base/no_destructor.h"
#include "net/base/completion_once_callback.h"
#include "net/base/net_errors.h"

namespace net {
class StreamSocket;

namespace cnb {

using Finish = base::OnceCallback<int(CompletionOnceCallback)>;

// The live sockets whose write side is still open. Sockets are used on one
// thread only, and each sees its own.
inline std::map<StreamSocket*, Finish>& Writers() {
  static thread_local base::NoDestructor<std::map<StreamSocket*, Finish>>
      writers;
  return *writers;
}

// End `socket`'s write side; no write may be pending. Returns a net error, or
// ERR_IO_PENDING and runs `done`, which must not destroy the socket. Works once.
inline int ShutdownWrite(StreamSocket* socket, CompletionOnceCallback done) {
  auto entry = Writers().extract(socket);
  if (entry.empty()) {
    return ERR_NOT_IMPLEMENTED;
  }
  return std::move(entry.mapped()).Run(std::move(done));
}

}  // namespace cnb
}  // namespace net

#endif  // NET_SOCKET_CNB_HALF_CLOSE_H_
