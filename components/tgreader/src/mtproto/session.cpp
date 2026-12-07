#include "mtproto/session.h"

#include <zlib.h>

#include <algorithm>
#include <cstring>

#include "crypto/crypto.h"
#include "tl/tl.h"

namespace tgr::mt {

// ------------------------------------------------------------------ Clock

static int64_t buildUnixSec() {
  // Parses __DATE__ ("Mmm dd yyyy"): a lower bound for "now" before any sync.
  static const char* kMonths = "JanFebMarAprMayJunJulAugSepOctNovDec";
  const char* d = __DATE__;
  int month = 0;
  for (int i = 0; i < 12; ++i)
    if (std::memcmp(d, kMonths + i * 3, 3) == 0) month = i;
  int day = (d[4] == ' ' ? 0 : d[4] - '0') * 10 + (d[5] - '0');
  int year = (d[7] - '0') * 1000 + (d[8] - '0') * 100 + (d[9] - '0') * 10 + (d[10] - '0');
  // days from civil (Howard Hinnant)
  int y = year - (month < 2);
  int era = y / 400;
  int yoe = y - era * 400;
  int mp = (month + 9) % 12;
  int doy = (153 * mp + 2) / 5 + day - 1;
  int doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  int64_t days = int64_t(era) * 146097 + doe - 719468;
  return days * 86400;
}

Clock::Clock(Port& port) : port_(port) {
  offsetMs_ = buildUnixSec() * 1000 - int64_t(port_.monotonicMs());
}

int64_t Clock::unixMs() const { return int64_t(port_.monotonicMs()) + offsetMs_; }

void Clock::syncUnixSec(int64_t serverSec) {
  int64_t target = serverSec * 1000 - int64_t(port_.monotonicMs());
  // Ignore jitter below 2 s once synced; always accept the first sync.
  int64_t diff = target - offsetMs_;
  if (!synced_ || diff > 2000 || diff < -2000) offsetMs_ = target;
  synced_ = true;
}

void Clock::setHint(int64_t unixSec) {
  if (synced_) return;
  int64_t target = unixSec * 1000 - int64_t(port_.monotonicMs());
  if (target > offsetMs_) offsetMs_ = target;
}

// ------------------------------------------------------------------ AuthKey

void AuthKey::set(const uint8_t k[256]) {
  std::memcpy(key, k, 256);
  uint8_t h[20];
  crypto::sha1(key, 256, h);
  id = loadLe64(h + 12);
  valid = true;
}

void AuthKey::wipe() {
  crypto::secureZero(key, sizeof key);
  id = 0;
  valid = false;
}

// ------------------------------------------------------------------ Session

Session::Session(Port& port, Clock& clock, SessionLimits limits)
    : port_(port), clock_(clock), lim_(limits), transport_(port) {
  newSessionId();
}

Session::~Session() {
  key_.wipe();
  salt_ = 0;
}

bool Session::connect(const DcEndpoint& dc, uint32_t timeoutMs) {
  transport_.close();
  if (!transport_.connect(dc.ip, dc.port, timeoutMs)) return false;
  newSessionId();
  return true;
}

void Session::close() { transport_.close(); }

void Session::setAuthKey(const AuthKey& key, uint64_t salt) {
  key_ = key;
  salt_ = salt;
}

void Session::newSessionId() {
  uint8_t r[8] = {0};
  port_.random(r, 8);
  sessionId_ = loadLe64(r);
  seqCount_ = 0;
  ackCount_ = 0;
}

uint64_t Session::nextMsgId() {
  int64_t ms = clock_.unixMs();
  uint64_t id = (uint64_t(ms / 1000) << 32) | ((uint64_t(ms % 1000) << 32) / 1000);
  id &= ~uint64_t(3);
  if (id <= lastMsgId_) id = lastMsgId_ + 4;
  lastMsgId_ = id;
  return id;
}

bool Session::rememberMsgId(uint64_t id) {
  if (id <= seenMin_) return false;
  for (uint64_t s : seen_)
    if (s == id) return false;
  uint64_t evicted = seen_[seenPos_];
  seen_[seenPos_] = id;
  seenPos_ = (seenPos_ + 1) % kSeen;
  if (evicted > seenMin_) seenMin_ = evicted;  // ids older than the window are replays
  return true;
}

void Session::computeKeyIv(const uint8_t msgKey[16], bool incoming, uint8_t key[32],
                           uint8_t iv[32]) const {
  const size_t x = incoming ? 8 : 0;
  uint8_t a[32], b[32];
  crypto::Sha256().update(msgKey, 16).update(key_.key + x, 36).finish(a);
  crypto::Sha256().update(key_.key + 40 + x, 36).update(msgKey, 16).finish(b);
  std::memcpy(key, a, 8);
  std::memcpy(key + 8, b + 8, 16);
  std::memcpy(key + 24, a + 24, 8);
  std::memcpy(iv, b, 8);
  std::memcpy(iv + 8, a + 8, 16);
  std::memcpy(iv + 24, b + 24, 8);
  crypto::secureZero(a, 32);
  crypto::secureZero(b, 32);
}

NetStatus Session::sendEncrypted(ByteView body, bool contentRelated, uint64_t& msgId) {
  msgId = nextMsgId();
  uint32_t seqno = contentRelated ? seqCount_ * 2 + 1 : seqCount_ * 2;
  if (contentRelated) ++seqCount_;
  size_t inner = 32 + body.size();
  size_t pad = 12 + (16 - (inner + 12) % 16) % 16;
  LargeBuf buf;
  if (!buf.resize(24 + inner + pad)) return NetStatus::TooLarge;
  uint8_t* p = buf.data() + 24;
  storeLe64(p, salt_);
  storeLe64(p + 8, sessionId_);
  storeLe64(p + 16, msgId);
  storeLe32(p + 24, seqno);
  storeLe32(p + 28, uint32_t(body.size()));
  std::memcpy(p + 32, body.data(), body.size());
  port_.random(p + inner, pad);

  uint8_t large[32];
  crypto::Sha256().update(key_.key + 88, 32).update(p, inner + pad).finish(large);
  uint8_t* msgKey = buf.data() + 8;
  std::memcpy(msgKey, large + 8, 16);
  storeLe64(buf.data(), key_.id);
  uint8_t k[32], iv[32];
  computeKeyIv(msgKey, false, k, iv);
  crypto::aesIgeEncrypt(k, iv, p, inner + pad);
  crypto::secureZero(k, 32);
  crypto::secureZero(iv, 32);
  return transport_.send(buf.view());
}

void Session::sendAcks() {
  if (!ackCount_ || !transport_.connected()) return;
  tl::Writer w;
  w.u32(tl::id::msgs_ack);
  w.vectorHeader(uint32_t(ackCount_));
  for (size_t i = 0; i < ackCount_; ++i) w.u64(acks_[i]);
  ackCount_ = 0;
  uint64_t id;
  sendEncrypted(ByteView(w.buffer()), false, id);
}

bool Session::inflate(ByteView packed, LargeBuf& out) {
  z_stream zs;
  std::memset(&zs, 0, sizeof zs);
  zs.zalloc = [](voidpf, uInt items, uInt size) -> voidpf {
    return mem::allocLarge(size_t(items) * size);
  };
  zs.zfree = [](voidpf, voidpf p) { mem::freeLarge(p); };
  if (inflateInit2(&zs, 15 + 32) != Z_OK) return false;
  out.clear();
  zs.next_in = const_cast<Bytef*>(packed.data());
  zs.avail_in = uInt(packed.size());
  bool ok = false;
  for (;;) {
    size_t have = out.size();
    size_t step = 16 * 1024;
    if (have >= lim_.maxInflated) break;  // limit reached before stream end
    if (have + step > lim_.maxInflated) step = lim_.maxInflated - have;
    if (!out.resize(have + step)) break;
    zs.next_out = out.data() + have;
    zs.avail_out = uInt(step);
    int r = ::inflate(&zs, Z_NO_FLUSH);
    out.resize(have + step - zs.avail_out);
    if (r == Z_STREAM_END) {
      ok = true;
      break;
    }
    if (r != Z_OK && r != Z_BUF_ERROR) break;
    if (r == Z_BUF_ERROR && zs.avail_in == 0) break;
  }
  inflateEnd(&zs);
  return ok;
}

ErrorCode Session::processMessage(uint64_t msgId, int32_t seqno, ByteView body, Pending* p, int depth) {
  if (seqno & 1) {
    if (ackCount_ == sizeof(acks_) / sizeof(acks_[0])) sendAcks();
    acks_[ackCount_++] = msgId;
  }
  tl::Reader r(body);
  uint32_t ctor = r.u32();
  if (!r.ok()) return ErrorCode::ProtocolViolation;
  switch (ctor) {
    case tl::kMsgContainer: {
      if (depth > 0) return ErrorCode::ProtocolViolation;
      uint32_t n = r.u32();
      if (!r.ok() || uint64_t(n) * 16 > r.remaining()) return ErrorCode::ProtocolViolation;
      for (uint32_t i = 0; i < n; ++i) {
        uint64_t id = r.u64();
        int32_t sq = r.i32();
        uint32_t len = r.u32();
        ByteView inner = r.raw(len);
        if (!r.ok() || (len % 4) != 0) return ErrorCode::ProtocolViolation;
        if ((id & 1) == 0 || !rememberMsgId(id)) continue;  // replay: drop silently
        ErrorCode e = processMessage(id, sq, inner, p, depth + 1);
        if (e != ErrorCode::Ok) return e;
      }
      return ErrorCode::Ok;
    }
    case tl::kGzipPacked: {
      ByteView packed = r.bytes();
      if (!r.ok()) return ErrorCode::ProtocolViolation;
      LargeBuf un;
      if (!inflate(packed, un)) return ErrorCode::ResourceLimit;
      // Process the unpacked object without re-acking.
      return processMessage(msgId, seqno & ~1, un.view(), p, depth + 1);
    }
    case tl::kRpcResult: {
      uint64_t req = r.u64();
      if (!r.ok()) return ErrorCode::ProtocolViolation;
      ByteView result = r.rest();
      if (!p || req != p->msgId || p->done) return ErrorCode::Ok;  // late answer: drop
      RpcOutcome& out = *p->out;
      tl::Reader rr(result);
      uint32_t rc = rr.peekU32();
      LargeBuf unpacked;
      if (rc == tl::kGzipPacked) {
        rr.u32();
        ByteView packed = rr.bytes();
        if (!rr.ok()) return ErrorCode::ProtocolViolation;
        if (!inflate(packed, unpacked)) {
          p->done = true;
          out.kind = RpcOutcome::Kind::Failed;
          out.code = ErrorCode::ResourceLimit;
          return ErrorCode::Ok;
        }
        result = unpacked.view();
        rr = tl::Reader(result);
        rc = rr.peekU32();
      }
      p->done = true;
      if (rc == tl::id::rpc_error) {
        rr.u32();
        out.kind = RpcOutcome::Kind::RpcError;
        out.errorCode = rr.i32();
        out.errorMessage = std::string(rr.bytes().str());
        if (!rr.ok()) return ErrorCode::ProtocolViolation;
      } else {
        out.kind = RpcOutcome::Kind::Ok;
        if (!out.body.resize(0) || !out.body.append(result.data(), result.size())) {
          out.kind = RpcOutcome::Kind::Failed;
          out.code = ErrorCode::ResourceLimit;
        }
      }
      return ErrorCode::Ok;
    }
    case tl::id::bad_server_salt: {
      uint64_t bad = r.u64();
      r.i32();
      r.i32();
      uint64_t salt = r.u64();
      if (!r.ok()) return ErrorCode::ProtocolViolation;
      salt_ = salt;
      if (p && bad == p->msgId && !p->done) p->resend = true;
      return ErrorCode::Ok;
    }
    case tl::id::bad_msg_notification: {
      uint64_t bad = r.u64();
      r.i32();
      int32_t code = r.i32();
      if (!r.ok()) return ErrorCode::ProtocolViolation;
      if (!p || bad != p->msgId || p->done) return ErrorCode::Ok;
      switch (code) {
        case 16:
        case 17:
          clock_.syncFromMsgId(msgId);
          lastMsgId_ = 0;
          p->resend = true;
          break;
        case 18:
        case 19:
        case 20:
        case 48:
          p->resend = true;
          break;
        case 32:
        case 33:
          p->resend = true;
          p->resetSession = true;
          break;
        default:
          p->fatal = ErrorCode::ProtocolViolation;
          break;
      }
      return ErrorCode::Ok;
    }
    case tl::id::new_session_created: {
      r.u64();
      r.u64();
      uint64_t salt = r.u64();
      if (!r.ok()) return ErrorCode::ProtocolViolation;
      salt_ = salt;
      return ErrorCode::Ok;
    }
    case tl::id::msgs_ack:
    case tl::id::pong:
    case tl::id::future_salts:
    case tl::id::msg_detailed_info:
    case tl::id::msg_new_detailed_info:
    case tl::id::msgs_state_info:
    case tl::id::msgs_all_info:
    case tl::id::msgs_state_req:
    case tl::id::msg_resend_req:
    case tl::id::destroy_session_ok:
    case tl::id::destroy_session_none:
      return ErrorCode::Ok;
    case tl::id::updateShort:
    case tl::id::updates:
    case tl::id::updatesCombined:
    case tl::id::updatesTooLong:
    case tl::id::updateShortMessage:
    case tl::id::updateShortChatMessage:
    case tl::id::updateShortSentMessage: {
      if (!onUpdates) return ErrorCode::Ok;  // acked above, dropped unparsed (spec 7.1)
      Arena arena(4096);
      tl::Decoder dec(arena, lim_.decode);
      tl::Reader ur(body);
      const tl::Object* o = dec.decodeObject(ur);
      if (o) onUpdates(*o);
      return ErrorCode::Ok;
    }
    default:
      return ErrorCode::Ok;  // unknown service object: acked and ignored
  }
}

ErrorCode Session::processPlaintext(uint8_t* data, size_t len, Pending* p) {
  if (len < 32 + 12) return ErrorCode::ProtocolViolation;
  uint64_t session = loadLe64(data + 8);
  uint64_t msgId = loadLe64(data + 16);
  int32_t seqno = int32_t(loadLe32(data + 24));
  uint32_t bodyLen = loadLe32(data + 28);
  if (session != sessionId_) return ErrorCode::ProtocolViolation;
  if (bodyLen % 4 != 0 || size_t(bodyLen) + 32 > len) return ErrorCode::ProtocolViolation;
  size_t padding = len - 32 - bodyLen;
  if (padding < 12 || padding > 1024) return ErrorCode::ProtocolViolation;
  if ((msgId & 1) == 0) return ErrorCode::ProtocolViolation;
  if (!rememberMsgId(msgId)) return ErrorCode::Ok;  // duplicate: drop
  return processMessage(msgId, seqno, ByteView(data + 32, bodyLen), p, 0);
}

ErrorCode Session::processOversize(size_t len, Pending* p, const Deadline& dl) {
  // Decrypt and verify the frame in chunks without buffering it (spec 7.2).
  uint8_t head[24];
  if (len < 24 + 48 || len % 16 != 8) return ErrorCode::ProtocolViolation;
  if (transport_.recvBody(head, 24, dl) != NetStatus::Ok) return ErrorCode::NetworkUnavailable;
  if (loadLe64(head) != key_.id) return ErrorCode::ProtocolViolation;
  uint8_t k[32], iv[32];
  computeKeyIv(head + 8, true, k, iv);
  crypto::IgeDecryptor dec(k, iv);
  crypto::secureZero(k, 32);
  crypto::secureZero(iv, 32);
  crypto::Sha256 h;
  h.update(key_.key + 96, 32);
  uint8_t first[64];
  size_t remaining = len - 24, done = 0;
  uint8_t chunk[1024];
  while (remaining) {
    size_t n = remaining < sizeof chunk ? remaining : sizeof chunk;
    if (transport_.recvBody(chunk, n, dl) != NetStatus::Ok) return ErrorCode::NetworkUnavailable;
    dec.process(chunk, n);
    h.update(chunk, n);
    if (done < sizeof first) std::memcpy(first + done, chunk, std::min(sizeof first - done, n));
    done += n;
    remaining -= n;
  }
  crypto::secureZero(chunk, sizeof chunk);
  uint8_t large[32];
  h.finish(large);
  if (std::memcmp(large + 8, head + 8, 16) != 0) return ErrorCode::ProtocolViolation;
  if (loadLe64(first + 8) != sessionId_) return ErrorCode::ProtocolViolation;
  uint64_t msgId = loadLe64(first + 16);
  if (!rememberMsgId(msgId)) return ErrorCode::Ok;
  if (ackCount_ == sizeof(acks_) / sizeof(acks_[0])) sendAcks();
  acks_[ackCount_++] = msgId;
  // With one request in flight any oversize answer belongs to it.
  if (p && !p->done) {
    p->done = true;
    p->tooLarge = true;
  }
  return ErrorCode::Ok;
}

ErrorCode Session::readAndProcess(const Deadline& wait, Pending* p, bool& gotFrame) {
  gotFrame = false;
  size_t len = 0;
  NetStatus s = transport_.recvLength(len, wait);
  if (s == NetStatus::Timeout) return ErrorCode::Ok;
  if (s == NetStatus::Cancelled) return ErrorCode::Cancelled;
  if (s != NetStatus::Ok) return ErrorCode::NetworkUnavailable;
  gotFrame = true;
  Deadline body = Deadline::in(port_, 15000, wait.cancelFlag());
  if (len == 4) {
    uint8_t e[4];
    if (transport_.recvBody(e, 4, body) != NetStatus::Ok) return ErrorCode::NetworkUnavailable;
    int32_t code = int32_t(loadLe32(e));
    transport_.close();
    if (code == -404) return ErrorCode::SessionRevoked;  // auth key unknown to the server
    if (code == -444) return ErrorCode::ProtocolViolation;
    return ErrorCode::NetworkUnavailable;  // -429 and others: transient
  }
  if (len > lim_.maxFrame) {
    ErrorCode e = processOversize(len, p, body);
    sendAcks();
    return e;
  }
  if (len < 24 + 48 || len % 16 != 8) {
    transport_.close();
    return ErrorCode::ProtocolViolation;
  }
  if (!frame_.resize(len)) return ErrorCode::ResourceLimit;
  if (transport_.recvBody(frame_.data(), len, body) != NetStatus::Ok) return ErrorCode::NetworkUnavailable;
  uint8_t* f = frame_.data();
  if (loadLe64(f) != key_.id) {
    transport_.close();
    return ErrorCode::ProtocolViolation;
  }
  uint8_t k[32], iv[32];
  computeKeyIv(f + 8, true, k, iv);
  crypto::aesIgeDecrypt(k, iv, f + 24, len - 24);
  crypto::secureZero(k, 32);
  crypto::secureZero(iv, 32);
  uint8_t large[32];
  crypto::Sha256().update(key_.key + 96, 32).update(f + 24, len - 24).finish(large);
  if (std::memcmp(large + 8, f + 8, 16) != 0) {
    transport_.close();
    return ErrorCode::ProtocolViolation;
  }
  ErrorCode e = processPlaintext(f + 24, len - 24, p);
  frame_.clear();
  if (e == ErrorCode::ProtocolViolation) {
    transport_.close();
    return e;
  }
  sendAcks();
  return e;
}

RpcOutcome Session::invoke(ByteView body, const Deadline& dl, int maxResends) {
  RpcOutcome out;
  if (!key_.valid) {
    out.code = ErrorCode::InvalidState;
    return out;
  }
  for (int attempt = 0; attempt <= maxResends; ++attempt) {
    if (!transport_.connected()) {
      out.code = ErrorCode::NetworkUnavailable;
      return out;
    }
    Pending p;
    p.out = &out;
    if (sendEncrypted(body, true, p.msgId) != NetStatus::Ok) {
      out.code = ErrorCode::NetworkUnavailable;
      return out;
    }
    out.resends = attempt;
    for (;;) {
      if (dl.cancelled()) {
        out.kind = RpcOutcome::Kind::Failed;
        out.code = ErrorCode::Cancelled;
        return out;
      }
      if (dl.expired()) {
        out.kind = RpcOutcome::Kind::Failed;
        out.code = ErrorCode::DeadlineExceeded;
        return out;
      }
      bool got = false;
      ErrorCode e = readAndProcess(dl, &p, got);
      if (e != ErrorCode::Ok) {
        out.kind = RpcOutcome::Kind::Failed;
        out.code = e == ErrorCode::Cancelled ? ErrorCode::Cancelled : e;
        return out;
      }
      if (p.fatal != ErrorCode::Ok) {
        out.kind = RpcOutcome::Kind::Failed;
        out.code = p.fatal;
        return out;
      }
      if (p.tooLarge) {
        out.kind = RpcOutcome::Kind::Failed;
        out.code = ErrorCode::ResourceLimit;
        return out;
      }
      if (p.done) return out;
      if (p.resend) {
        if (p.resetSession) newSessionId();
        break;
      }
    }
  }
  out.kind = RpcOutcome::Kind::Failed;
  out.code = ErrorCode::ProtocolViolation;  // resend budget exhausted
  return out;
}

ErrorCode Session::pump(const Deadline& wait) {
  if (!transport_.connected()) return ErrorCode::NetworkUnavailable;
  bool got = false;
  ErrorCode e = readAndProcess(wait, nullptr, got);
  return e;
}

// ------------------------------------------------------------------ plain messages

NetStatus Session::sendPlain(ByteView body) {
  tl::Writer w;
  w.u64(0);
  w.u64(nextMsgId());
  w.u32(uint32_t(body.size()));
  w.raw(body);
  return transport_.send(ByteView(w.buffer()));
}

ErrorCode Session::recvPlain(LargeBuf& body, const Deadline& dl) {
  size_t len = 0;
  NetStatus s = transport_.recvLength(len, dl);
  if (s == NetStatus::Cancelled) return ErrorCode::Cancelled;
  if (s == NetStatus::Timeout) return ErrorCode::DeadlineExceeded;
  if (s != NetStatus::Ok) return ErrorCode::NetworkUnavailable;
  Deadline bd = Deadline::in(port_, 15000, dl.cancelFlag());
  if (len == 4) {
    uint8_t e[4];
    transport_.recvBody(e, 4, bd);
    transport_.close();
    return ErrorCode::NetworkUnavailable;
  }
  if (len < 20 || len > 64 * 1024) {
    transport_.close();
    return ErrorCode::ProtocolViolation;
  }
  LargeBuf f;
  if (!f.resize(len)) return ErrorCode::ResourceLimit;
  if (transport_.recvBody(f.data(), len, bd) != NetStatus::Ok) return ErrorCode::NetworkUnavailable;
  if (loadLe64(f.data()) != 0) return ErrorCode::ProtocolViolation;
  uint64_t msgId = loadLe64(f.data() + 8);
  uint32_t n = loadLe32(f.data() + 16);
  if (size_t(n) + 20 > len) return ErrorCode::ProtocolViolation;
  clock_.syncFromMsgId(msgId);
  body.clear();
  if (!body.append(f.data() + 20, n)) return ErrorCode::ResourceLimit;
  return ErrorCode::Ok;
}

}  // namespace tgr::mt
