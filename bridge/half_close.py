"""Teach NaiveProxy's CONNECT and TLS sockets to end their write side.

Chromium's StreamSocket can only disconnect. Each socket type the bridge opens
gets its own way to send what its protocol calls end of data, registered in
cnb::Writers() (cnb_half_close.h) while the socket lives:

  HTTP/2 CONNECT   a DATA frame of nothing but padding with END_STREAM
  HTTP/3 CONNECT   the QUIC stream's FIN
  TLS              close_notify

A finish completes once nothing of it is left in Chromium's own buffers, so
that disconnecting right after it cannot cut off the end of the upload.

Reads go on afterwards, and the other way round: a peer that ended its side
first no longer ends ours.
"""
from pathlib import Path


def prepare(net, edit):
    """The changed files, {path: text}; nothing is written."""
    header = net / "socket/cnb_half_close.h"
    if header.exists():
        raise ValueError(f"{header} already exists")
    changes = {header: Path(__file__).with_name(header.name).read_text()}

    def change(path, edits):
        changes[net / path] = edit((net / path).read_text(), edits, path)

    def socket(path, name, constructed, finish, extra=()):
        """Register `finish` (a lambda body; `self`, `done`) for the class."""
        change(path, [
            ("namespace net {\n", '#include "net/socket/cnb_half_close.h"\n\nnamespace net {\n', 1),
            (constructed, f"""{constructed}
  cnb::Writers().emplace(
      this, base::BindOnce(
                []({name}* self, CompletionOnceCallback done) -> int {{
{finish}
                }},
                base::Unretained(this)));""", 1),
            (f"{name}::~{name}() {{", f"{name}::~{name}() {{\n  cnb::Writers().erase(this);", 1),
            *extra,
        ])

    # The peer's END_STREAM is an EOF for reads and nothing more: upstream would
    # answer it with our own END_STREAM, cutting off an upload still under way.
    socket("spdy/spdy_proxy_client_socket.cc", "SpdyProxyClientSocket",
           "  spdy_stream_->SetDelegate(this);", """\
                  if (!self->spdy_stream_ || self->next_state_ != STATE_OPEN ||
                      self->write_callback_) {
                    return ERR_SOCKET_NOT_CONNECTED;
                  }
                  self->write_callback_ = std::move(done);
                  self->end_stream_state_ = EndStreamState::kEndStreamSent;
                  auto empty = base::MakeRefCounted<IOBufferWithSize>(0);
                  self->spdy_stream_->SendData(empty.get(), 0,
                                               NO_MORE_DATA_TO_SEND);
                  return ERR_IO_PENDING;""", (
               ("  if (next_state_ == STATE_CLOSED && read_buffer_queue_.IsEmpty()) {",
                """  if ((next_state_ == STATE_CLOSED ||
       (spdy_stream_ && spdy_stream_->IsRemoteClosed())) &&
      read_buffer_queue_.IsEmpty()) {""", 1),
               ("    if (end_stream_state_ == EndStreamState::kNone) {",
                """    if (end_stream_state_ == EndStreamState::kNone &&
        !cnb::Writers().contains(this)) {""", 1),
               ("""    CHECK(write_callback_.is_null());
    return;""", """    // The stream may close as soon as this returns, which would report the
    // finish as ERR_CONNECTION_CLOSED: complete it first. The callback must
    // not destroy the socket.
    if (write_callback_) {
      std::move(write_callback_).Run(OK);
    }
    return;""", 1),
           ))
    # NaiveProxy pads a RST_STREAM with a DATA frame that has END_STREAM. After
    # our own END_STREAM that is DATA on a stream already ended, for which a
    # peer may close the whole connection and every tunnel in it: Rust's h2
    # does. Such a stream is reset without the padding.
    change("spdy/spdy_stream.h", [
        ("  bool IsLocallyClosed() const;\n", """  bool IsLocallyClosed() const;

  // Whether END_STREAM was sent or is queued.
  bool CnbEndStreamQueued() const {
    return pending_send_status_ == NO_MORE_DATA_TO_SEND;
  }
""", 1)])
    change("spdy/spdy_session.cc", [
        ("""  if (session_send_window_size_ >= 72) {
    constexpr int kNonPaddingSize =""", """  const auto cnb_stream = active_streams_.find(stream_id);
  const bool cnb_ended = cnb_stream != active_streams_.end() &&
                         cnb_stream->second->CnbEndStreamQueued();
  if (!cnb_ended && session_send_window_size_ >= 72) {
    constexpr int kNonPaddingSize =""", 1),
        # Our own END_STREAM takes the place of that padded reset, and its size:
        # bare, it would be a record of one short length after every upload.
        ("""  // TODO(mbelshe): reduce memory copies here.
  DCHECK(buffered_spdy_framer_.get());
""", """  if (len == 0 && (flags & spdy::DATA_FLAG_FIN) &&
      session_send_window_size_ >= 72 && stream->send_window_size() >= 72) {
    const size_t frame_size = base::RandIntInclusive(48, 72);
    const size_t padding_length = frame_size - spdy::kDataFrameMinimumSize;
    spdy::SpdyFrameBuilder builder(frame_size);
    builder.BeginNewFrame(spdy::SpdyFrameType::DATA,
                          spdy::DATA_FLAG_FIN | spdy::DATA_FLAG_PADDED,
                          stream_id, padding_length);
    builder.WriteUInt8(padding_length - 1);
    const std::string padding(padding_length - 1, 0);
    builder.WriteBytes(padding.data(), padding.size());
    DecreaseSendWindowSize(padding_length);
    *end_stream = true;
    auto buffer = std::make_unique<SpdyBuffer>(
        std::make_unique<spdy::SpdySerializedFrame>(builder.take()));
    buffer->AddConsumeCallback(
        base::BindRepeating(&SpdySession::OnWriteBufferConsumed,
                            weak_factory_.GetWeakPtr(), padding_length));
    return buffer;
  }

  // TODO(mbelshe): reduce memory copies here.
  DCHECK(buffered_spdy_framer_.get());
""", 1)])
    # The stream takes a sent frame's size for that much of its data.
    change("spdy/spdy_stream.cc", [
        ("  pending_send_data_->DidConsume(frame_payload_size);", """\
  pending_send_data_->DidConsume(
      std::min(static_cast<int>(frame_payload_size),
               pending_send_data_->BytesRemaining()));""", 1)])

    # When the peer ended its side before, sending the FIN closes the stream,
    # which its handle reports as ERR_CONNECTION_CLOSED.
    socket("quic/quic_proxy_client_socket.cc", "QuicProxyClientSocket",
           "  DCHECK(stream_->IsOpen());", """\
                  if (self->next_state_ != STATE_CONNECT_COMPLETE ||
                      !self->stream_->IsOpen() || self->write_callback_) {
                    return ERR_SOCKET_NOT_CONNECTED;
                  }
                  return self->stream_->WriteStreamData(
                      {}, /*fin=*/true,
                      base::BindOnce(
                          [](base::WeakPtr<QuicProxyClientSocket> socket,
                             CompletionOnceCallback done, int rv) {
                            if (rv == ERR_CONNECTION_CLOSED && socket &&
                                socket->stream_->fin_sent()) {
                              rv = OK;
                            }
                            std::move(done).Run(rv);
                          },
                          self->weak_factory_.GetWeakPtr(), std::move(done)));""", (
               # Upstream never tells the stream that the peer's FIN was read,
               # so it counts as open after both FINs and the reset would make
               # the peer drop what it has not read yet of the upload.
               ("  stream_->Reset(quic::QUIC_STREAM_CANCELLED);",
                """  if (stream_->IsDoneReading()) {
    stream_->OnFinRead();
  }
  stream_->Reset(quic::QUIC_STREAM_CANCELLED);""", 1),
               ("  cnb::Writers().emplace(\n", """\
  cnb::Unacked().emplace(
      this, base::BindRepeating(
                [](const QuicProxyClientSocket* self) {
                  return self->stream_->CnbUnacked();
                },
                base::Unretained(this)));
  cnb::Writers().emplace(
""", 1),
               ("  cnb::Writers().erase(this);",
                "  cnb::Unacked().erase(this);\n  cnb::Writers().erase(this);", 1),
           ))
    change("quic/quic_chromium_client_stream.h", [
        ("    bool fin_sent() const;\n", """    bool fin_sent() const;
    bool CnbUnacked() const {
      return stream_ && stream_->IsWaitingForAcks();
    }
""", 1)])
    # A FIN held back by the congestion window is not buffered data. Reported
    # as written, the reset that follows a disconnect would replace it and make
    # the peer drop the end of the upload.
    change("quic/quic_chromium_client_stream.cc", [
        ("""  WriteOrBufferBody(data, fin);
  return !HasBufferedData();  // Was all data written?""",
         """  WriteOrBufferBody(data, fin);
  // Was everything written, the FIN included?
  return !HasBufferedData() && (!fin || fin_sent());""", 1),
        ("  if (!HasBufferedData() && handle_)\n",
         "  if (!HasBufferedData() && (!fin_buffered() || fin_sent()) && handle_)\n", 1),
    ])

    # A second SSL_shutdown would wait for the peer's close_notify and discard
    # application data, so there is only ever one. close_notify must be out of
    # the ciphertext buffer before the finish completes, and that buffer empty
    # before it goes in, or SSL_shutdown would leave the alert pending.
    socket("socket/ssl_client_socket_impl.cc", "SSLClientSocketImpl",
           "      net_log_(stream_socket_->NetLog()) {", """\
                  if (!self->completed_connect_ || self->disconnected_ ||
                      self->user_write_callback_) {
                    return ERR_SOCKET_NOT_CONNECTED;
                  }
                  int rv = self->CnbFinishWrite();
                  if (rv == ERR_IO_PENDING) {
                    self->user_write_callback_ = std::move(done);
                  }
                  return rv;""", (
               ("int SSLClientSocketImpl::DoPayloadWrite() {",
                """int SSLClientSocketImpl::CnbFinishWrite() {
  int rv = transport_adapter_->CnbDrain();
  if (rv != OK || (SSL_get_shutdown(ssl_.get()) & SSL_SENT_SHUTDOWN)) {
    return rv;
  }
  crypto::OpenSSLErrStackTracer err_tracer(FROM_HERE);
  rv = SSL_shutdown(ssl_.get());
  if (rv < 0) {
    return MapOpenSSLError(SSL_get_error(ssl_.get(), rv), err_tracer);
  }
  return transport_adapter_->CnbDrain();
}

int SSLClientSocketImpl::DoPayloadWrite() {""", 1),
               ("  if (user_write_buf_)\n    rv_write = DoPayloadWrite();\n",
                """  if (user_write_buf_)
    rv_write = DoPayloadWrite();
  else if (user_write_callback_)
    rv_write = CnbFinishWrite();
""", 1),
           ))
    change("socket/ssl_client_socket_impl.h", [
        ("  int DoPayloadWrite();\n", "  int CnbFinishWrite();\n  int DoPayloadWrite();\n", 1)])
    # OnWriteReady reports only a buffer that was full. Report an empty one too,
    # but only while a finish waits for it: every other write is unaffected.
    change("socket/socket_bio_adapter.h", [
        ("  bool HasPendingReadData();\n", """  bool HasPendingReadData();

  // OK once all ciphertext is written, or a write error; else ERR_IO_PENDING,
  // and OnWriteReady follows when that changes.
  int CnbDrain() {
    cnb_draining_ = write_error_ == ERR_IO_PENDING;
    return write_error_;
  }
""", 1),
        ("  int write_error_ = OK;\n", """  int write_error_ = OK;

  // Whether a caller of CnbDrain() waits for the write buffer to empty.
  bool cnb_draining_ = false;
""", 1),
    ])
    change("socket/socket_bio_adapter.cc", [
        ("  if (was_full) {",
         "  if (was_full || (cnb_draining_ && write_error_ != ERR_IO_PENDING)) {", 1)])
    return changes
