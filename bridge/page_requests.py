"""Make NaiveProxy's visit to the proxy's site look more like Chrome's.

Upstream loads the home page before the first tunnel and requests one of its
files beside every later one (PreambleGetter). An observer can still tell that
from a browser, by lengths alone:

  Images are requested with HEAD, so nothing comes back. The visit now loads
  them, up to 16 files in all; the requests beside later tunnels stay as they
  are, to save traffic.

  Files are read up to the first piece and later given up with a reset. They are
  now read to their end.

  Over HTTP/3 a stream's priority goes out in a packet of its own, twice for a
  page's file. It now shares the packet of the request, as with QuicHttpStream,
  and there is one, of the value Chrome sends for that kind of file.
"""


def prepare(net, edit, changes):
    """Adds to `changes`, {path: text}; nothing is written."""
    def change(path, edits):
        text = changes.get(net / path) or (net / path).read_text()
        changes[net / path] = edit(text, edits, path)

    change("tools/naive/preamble_getter.cc", [
        ("    AddHeaders(req.path, req.ext, headers);\n", """\
    AddHeaders(req.path, req.ext, headers);
    // The first load (not StartOne), but not so much of a page full of images
    // that the tunnels have to wait for it.
    if (log_url && preamble_index <= 16) {
      headers.SetHeader("_method", "GET");
    }
""", 1),
        # What Chrome gives the first images of a page.
        ('    headers.SetHeader("priority", "i");\n',
         '    headers.SetHeader("priority", "u=2, i");\n', 1),
        ("""    // Skips parsing non-root pages, which is not decoded yet.
    return OK;
""", """    // Skips parsing non-root pages, which is not decoded yet.
    requests_[preamble_index]->next_state = STATE_READ;
    return OK;
""", 1)])
    change("quic/quic_proxy_client_socket.cc", [
        ("""      RequestPriority priority = LOWEST;
      if (*path == "/" || path->ends_with(".css")) {
        priority = HIGHEST;
      } else if (path->ends_with(".js")) {
        priority = LOW;
      }
""", """      // As in the priority header of these requests.
      const bool css = path->ends_with(".css");
      const bool incremental = !css && !path->ends_with(".js");
      const RequestPriority priority =
          *path == "/" || css ? HIGHEST : MEDIUM;
""", 1),
        ("          quic::HttpStreamPriority{urgency, kDefaultPriorityIncremental}));\n",
         "          quic::HttpStreamPriority{urgency, incremental}));\n", 1)])
    change("http/http_proxy_connect_job.cc", [
        ("""  uint8_t urgency = ConvertRequestPriorityToQuicPriority(kH2QuicTunnelPriority);
  quic_stream->SetPriority(quic::QuicStreamPriority(
      quic::HttpStreamPriority{urgency, kDefaultPriorityIncremental}));
""", """  // Until Connect() has sent the request.
  auto packet_flusher = quic_session_->CreatePacketBundler();
  // A page's file gets its own priority there.
  if (params_->endpoint().host() != "preamble") {
    uint8_t urgency =
        ConvertRequestPriorityToQuicPriority(kH2QuicTunnelPriority);
    quic_stream->SetPriority(quic::QuicStreamPriority(
        quic::HttpStreamPriority{urgency, kDefaultPriorityIncremental}));
  }
""", 1)])
