#include "client/net.h"

#include <cstdlib>
#include <cstring>

#include "tl/decoder.h"

namespace tgr::client {

static bool endsWithNumber(const std::string& msg, const char* prefix, int32_t& n) {
  size_t pl = std::strlen(prefix);
  size_t pos = msg.find(prefix);
  if (pos == std::string::npos) return false;
  const char* d = msg.c_str() + pos + pl;
  if (*d < '0' || *d > '9') return false;
  n = int32_t(std::strtol(d, nullptr, 10));
  return true;
}

RpcErr mapRpcError(int32_t code, const std::string& msg) {
  RpcErr e;
  int32_t n = 0;
  if (endsWithNumber(msg, "_MIGRATE_", n)) {
    e.code = ErrorCode::NetworkUnavailable;
    e.migrateDc = n;
    return e;
  }
  if (endsWithNumber(msg, "FLOOD_PREMIUM_WAIT_", n) || endsWithNumber(msg, "FLOOD_WAIT_", n)) {
    e.code = ErrorCode::FloodWait;
    e.retryAfter = n;
    return e;
  }
  static const char* kRevoked[] = {"AUTH_KEY_UNREGISTERED", "SESSION_REVOKED", "SESSION_EXPIRED",
                                   "USER_DEACTIVATED", "USER_DEACTIVATED_BAN", "AUTH_KEY_DUPLICATED"};
  for (const char* r : kRevoked)
    if (msg == r) return e.code = ErrorCode::SessionRevoked, e;
  if (msg == "PASSWORD_HASH_INVALID") return e.code = ErrorCode::PasswordInvalid, e;
  if (msg == "CHANNEL_PRIVATE" || msg == "CHAT_FORBIDDEN" || msg == "CHANNEL_INVALID")
    return e.code = ErrorCode::AccessDenied, e;
  if (msg == "PEER_ID_INVALID") return e.code = ErrorCode::PeerUnavailable, e;
  if (code == 500 || code == -503 || code == -500) {
    e.code = ErrorCode::NetworkUnavailable;
    e.transient = true;
    return e;
  }
  if (code == 401) return e.code = ErrorCode::SessionRevoked, e;
  if (code == 403) return e.code = ErrorCode::AccessDenied, e;
  if (code == 400) return e.code = ErrorCode::InvalidArgument, e;
  e.code = ErrorCode::Internal;
  return e;
}

Net::Net(Port& port, const Config& cfg) : port_(port), cfg_(cfg), clock_(port) {
  if (!cfg.bootstrapDcs.empty()) {
    for (const auto& d : cfg.bootstrapDcs) endpoints_[d.id].push_back({d.id, d.ipv4, d.port});
  } else {
    for (const auto& d : mt::builtinDcs(cfg.testDc)) endpoints_[d.id].push_back(d);
  }
  if (!cfg.rsaKeys.empty()) {
    for (const auto& k : cfg.rsaKeys)
      rsa_.push_back({k.modulus, k.exponent, mt::rsaFingerprint(ByteView(k.modulus), ByteView(k.exponent))});
  } else {
    rsa_ = mt::builtinRsaKeys(cfg.testDc);
  }
  init_.apiId = cfg.apiId;
  init_.deviceModel = cfg.deviceModel;
  init_.systemVersion = cfg.systemVersion;
  init_.appVersion = cfg.appVersion;
  init_.systemLangCode = cfg.systemLangCode;
  init_.langCode = cfg.langCode;
}

Net::~Net() { wipe(); }

mt::SessionLimits Net::limits() const {
  mt::SessionLimits l;
  l.maxFrame = cfg_.maxFrameBytes;
  l.maxInflated = cfg_.maxInflatedBytes;
  l.decode.maxDepth = cfg_.maxTlDepth;
  l.decode.maxObjects = cfg_.maxTlObjects;
  return l;
}

const mt::AuthKey& Net::key() const {
  static const mt::AuthKey empty;
  return session_ ? session_->authKey() : empty;
}

void Net::close() {
  if (session_) session_->close();
  inited_ = false;
}

void Net::wipe() {
  session_.reset();  // Session destructor wipes the key
  inited_ = false;
  authorized_ = false;
  dcId_ = 0;
}

bool Net::open(int32_t dcId, const Deadline& dl) {
  auto it = endpoints_.find(dcId);
  if (it == endpoints_.end()) return false;
  if (!session_) {
    session_ = std::make_unique<mt::Session>(port_, clock_, limits());
    session_->onUpdates = updates_;
  }
  for (const auto& ep : it->second) {
    if (dl.cancelled() || dl.expired()) return false;
    uint32_t t = dl.remainingMs();
    if (t > cfg_.connectTimeoutMs) t = cfg_.connectTimeoutMs;
    if (session_->connect(ep, t)) {
      dcId_ = dcId;
      inited_ = false;
      return true;
    }
  }
  return false;
}

ErrorCode Net::connectNewKey(int32_t dcId, const Deadline& dl) {
  session_.reset();
  if (!open(dcId, dl)) return dl.cancelled() ? ErrorCode::Cancelled : ErrorCode::NetworkUnavailable;
  auto hs = mt::createAuthKey(*session_, dcId, cfg_.testDc, rsa_, dl);
  if (hs.code != ErrorCode::Ok) {
    session_.reset();
    return hs.code;
  }
  session_->setAuthKey(hs.key, hs.salt);
  hs.key.wipe();
  return ErrorCode::Ok;
}

ErrorCode Net::connectWithKey(int32_t dcId, const mt::AuthKey& key, uint64_t salt, const Deadline& dl) {
  session_.reset();
  session_ = std::make_unique<mt::Session>(port_, clock_, limits());
  session_->onUpdates = updates_;
  session_->setAuthKey(key, salt);
  if (!open(dcId, dl)) {
    dcId_ = dcId;  // remember for later reconnects
    return dl.cancelled() ? ErrorCode::Cancelled : ErrorCode::NetworkUnavailable;
  }
  return ErrorCode::Ok;
}

void Net::setUpdatesHandler(std::function<void(const tl::Object&)> h) {
  updates_ = std::move(h);
  if (session_) session_->onUpdates = updates_;
}

ErrorCode Net::pump(const Deadline& wait) {
  if (!session_) return ErrorCode::NetworkUnavailable;
  if (!session_->connected() && !open(dcId_, wait)) return ErrorCode::NetworkUnavailable;
  return session_->pump(wait);
}

mt::RpcOutcome Net::call(ByteView query, const Deadline& dl) {
  mt::RpcOutcome out;
  if (!session_ || !session_->authKey().valid) {
    out.code = ErrorCode::InvalidState;
    return out;
  }
  int networkRetries = 0, transientRetries = 0;
  for (;;) {
    if (dl.cancelled()) {
      out = mt::RpcOutcome();
      out.code = ErrorCode::Cancelled;
      return out;
    }
    if (!session_->connected()) {
      if (!open(dcId_, dl)) {
        out = mt::RpcOutcome();
        out.code = dl.cancelled() ? ErrorCode::Cancelled
                   : dl.expired() ? ErrorCode::DeadlineExceeded
                                  : ErrorCode::NetworkUnavailable;
        return out;
      }
    }
    Bytes inner = authorized_ ? api::wrapWithoutUpdates(query) : query.toBytes();
    Bytes wire = inited_ ? std::move(inner) : api::wrapInit(init_, ByteView(inner));
    out = session_->invoke(ByteView(wire), dl);
    if (out.kind == mt::RpcOutcome::Kind::Failed && out.code == ErrorCode::NetworkUnavailable &&
        networkRetries < 2 && !dl.expired()) {
      ++networkRetries;
      session_->close();
      continue;
    }
    if (out.kind != mt::RpcOutcome::Kind::Failed) inited_ = true;
    if (out.kind == mt::RpcOutcome::Kind::RpcError) {
      RpcErr e = mapRpcError(out.errorCode, out.errorMessage);
      if (e.transient && transientRetries < 2 && dl.remainingMs() > 1500) {
        ++transientRetries;
        uint64_t until = port_.monotonicMs() + 1000;
        while (port_.monotonicMs() < until && !dl.cancelled()) port_.yield();
        continue;
      }
    }
    return out;
  }
}

void Net::refreshConfig(const Deadline& dl) {
  auto out = call(ByteView(api::helpGetConfig()), dl);
  if (!out.ok()) return;
  Arena arena;
  tl::Decoder dec(arena, {cfg_.maxTlDepth, cfg_.maxTlObjects});
  tl::Reader r(out.body.view());
  const tl::Object* c = dec.decodeObject(r);
  if (!c || c->id != tl::id::config) return;
  const tl::Vector* v = (*c)[tl::f::config::dc_options].vec();
  if (!v) return;
  std::map<int32_t, std::vector<mt::DcEndpoint>> fresh;
  for (uint32_t i = 0; i < v->size(); ++i) {
    const tl::Object* o = (*v)[i].obj();
    if (!o) continue;
    uint32_t flags = uint32_t((*o)[tl::f::dcOption::flags].asInt());
    // IPv4, not media-only, not CDN, not TCPO-only.
    if (flags & (1u << 0 | 1u << 1 | 1u << 2 | 1u << 3)) continue;
    int32_t id = (*o)[tl::f::dcOption::id].asInt();
    std::string ip((*o)[tl::f::dcOption::ip_address].str());
    int32_t port = (*o)[tl::f::dcOption::port].asInt();
    if (id > 0 && port > 0 && port < 65536) fresh[id].push_back({id, ip, uint16_t(port)});
  }
  if (!fresh.empty() && cfg_.bootstrapDcs.empty()) {
    for (auto& kv : fresh) endpoints_[kv.first] = kv.second;
  }
}

}  // namespace tgr::client
