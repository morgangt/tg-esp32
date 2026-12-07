#include "mtproto/transport.h"

namespace tgr::mt {

static constexpr uint32_t kSliceMs = 100;  // keeps cancel/suspend responsive

bool Transport::connect(const std::string& ip, uint16_t port, uint32_t timeoutMs) {
  sock_ = port_.connect(ip.c_str(), port, timeoutMs);
  if (!sock_) return false;
  uint8_t tag = 0xef;  // abridged
  if (sock_->send(&tag, 1) != 1) {
    sock_.reset();
    return false;
  }
  return true;
}

NetStatus Transport::send(ByteView payload) {
  if (!sock_) return NetStatus::Closed;
  size_t words = payload.size() / 4;
  uint8_t hdr[4];
  size_t hl;
  if (words < 0x7f) {
    hdr[0] = uint8_t(words);
    hl = 1;
  } else {
    hdr[0] = 0x7f;
    hdr[1] = uint8_t(words);
    hdr[2] = uint8_t(words >> 8);
    hdr[3] = uint8_t(words >> 16);
    hl = 4;
  }
  if (sock_->send(hdr, hl) != int(hl) ||
      sock_->send(payload.data(), payload.size()) != int(payload.size())) {
    sock_.reset();
    return NetStatus::Closed;
  }
  return NetStatus::Ok;
}

NetStatus Transport::recvExact(uint8_t* buf, size_t n, const Deadline& dl) {
  size_t got = 0;
  while (got < n) {
    if (!sock_) return NetStatus::Closed;
    if (dl.cancelled()) return NetStatus::Cancelled;
    uint32_t rem = dl.remainingMs();
    if (rem == 0) return NetStatus::Deadline;
    int r = sock_->recv(buf + got, n - got, rem < kSliceMs ? rem : kSliceMs);
    if (r < 0) {
      sock_.reset();
      return NetStatus::Closed;
    }
    got += size_t(r);
  }
  return NetStatus::Ok;
}

NetStatus Transport::recvLength(size_t& len, const Deadline& wait) {
  if (!sock_) return NetStatus::Closed;
  uint8_t b = 0;
  for (;;) {
    if (wait.cancelled()) return NetStatus::Cancelled;
    uint32_t rem = wait.remainingMs();
    if (rem == 0) return NetStatus::Timeout;
    int r = sock_->recv(&b, 1, rem < kSliceMs ? rem : kSliceMs);
    if (r < 0) {
      sock_.reset();
      return NetStatus::Closed;
    }
    if (r == 1) break;
  }
  // Once a frame started, the rest must arrive within a bounded time.
  Deadline body = Deadline::in(port_, 15000, wait.cancelFlag());
  size_t words;
  if (b < 0x7f) {
    words = b;
  } else if (b == 0x7f) {
    uint8_t l[3];
    NetStatus s = recvExact(l, 3, body);
    if (s != NetStatus::Ok) {
      sock_.reset();
      return s == NetStatus::Cancelled ? s : NetStatus::Closed;
    }
    words = size_t(l[0]) | size_t(l[1]) << 8 | size_t(l[2]) << 16;
  } else {
    sock_.reset();  // quick-ack bit is never requested
    return NetStatus::Closed;
  }
  len = words * 4;
  return NetStatus::Ok;
}

NetStatus Transport::recvBody(uint8_t* buf, size_t n, const Deadline& dl) {
  NetStatus s = recvExact(buf, n, dl);
  if (s != NetStatus::Ok) sock_.reset();  // frame boundary lost
  return s;
}

}  // namespace tgr::mt
