#include "client/client_impl.h"

#include <chrono>
#include <cstring>

#include "auth/srp.h"
#include "crypto/crypto.h"
#include "tl/decoder.h"

namespace tgr {

// ================================================================ SecretBuffer

SecretBuffer::SecretBuffer(const char* data, size_t len) { append(data, len); }
SecretBuffer::~SecretBuffer() { wipe(); }
SecretBuffer::SecretBuffer(SecretBuffer&& o) noexcept : buf_(std::move(o.buf_)) { o.buf_.clear(); }
SecretBuffer& SecretBuffer::operator=(SecretBuffer&& o) noexcept {
  if (this != &o) {
    wipe();
    buf_ = std::move(o.buf_);
    o.buf_.clear();
  }
  return *this;
}
void SecretBuffer::append(const char* data, size_t len) {
  // Grow manually so no unwiped copy is left behind by vector reallocation.
  std::vector<uint8_t> n;
  n.reserve(buf_.size() + len);
  n.insert(n.end(), buf_.begin(), buf_.end());
  n.insert(n.end(), reinterpret_cast<const uint8_t*>(data), reinterpret_cast<const uint8_t*>(data) + len);
  wipe();
  buf_ = std::move(n);
}
void SecretBuffer::wipe() {
  if (!buf_.empty()) crypto::secureZero(buf_.data(), buf_.capacity());
  buf_.clear();
}

// ================================================================ Page

Page::Page() = default;
Page::~Page() = default;
Page::Page(Page&&) noexcept = default;
Page& Page::operator=(Page&&) noexcept = default;
Page::Page(std::unique_ptr<PageImpl> impl) : impl_(std::move(impl)) {}
PageKind Page::kind() const { return impl_ ? impl_->kind : PageKind::Dialogs; }
uint32_t Page::handle() const { return impl_ ? impl_->handle : 0; }
bool Page::valid() const { return impl_ && impl_->valid.load(); }
bool Page::endOfList() const { return impl_ && impl_->end; }
Cursor Page::next() const { return impl_ ? impl_->next : Cursor(); }
size_t Page::size() const { return impl_ && impl_->valid.load() ? impl_->count : 0; }
const Dialog& Page::dialog(size_t i) const { return impl_->dialogs[i]; }
const Message& Page::message(size_t i) const { return impl_->messages[i]; }
void Page::release() { impl_.reset(); }

// ================================================================ factory

std::unique_ptr<TgClient> TgClient::create(const Config& config, Port& port) {
  if (config.apiId <= 0 || config.apiHash.empty()) return nullptr;
  if (config.eventQueueCapacity < 4 || config.maxFrameBytes < 4096) return nullptr;
  mem::setPort(&port);
  auto c = std::unique_ptr<ClientImpl>(new ClientImpl(config, port));
  c->start();
  return c;
}

ClientImpl::ClientImpl(const Config& cfg, Port& port)
    : cfg_(cfg),
      port_(port),
      events_(cfg.eventQueueCapacity),
      pages_(std::make_shared<PageTracker>()),
      net_(port, cfg_),
      store_(port) {}

void ClientImpl::start() {
  worker_ = port_.spawn("tgreader", cfg_.workerStackBytes, [this] { workerMain(); });
}

ClientImpl::~ClientImpl() {
  {
    std::lock_guard<std::mutex> g(mu_);
    stopping_ = true;
    if (current_) current_->cancel = true;
    for (auto& op : queue_) op->cancel = true;
    if (current_) current_->cv.notify_all();
  }
  cv_.notify_all();
  if (worker_) worker_->join();
  worker_.reset();
  net_.wipe();
  for (uint32_t h : pages_->invalidateAll()) (void)h;
  events_.clear();
  queue_.clear();
  recent_.clear();
  current_.reset();
}

// ================================================================ owner side

std::shared_ptr<OpState> ClientImpl::findOp(OpId id) {
  std::lock_guard<std::mutex> g(mu_);
  if (current_ && current_->id == id) return current_;
  for (auto& op : queue_)
    if (op->id == id) return op;
  for (auto& op : recent_)
    if (op->id == id) return op;
  return nullptr;
}

Accepted ClientImpl::acceptMain(OpKind kind, const std::function<void(OpState&)>& init, bool needPage) {
  Accepted a;
  std::lock_guard<std::mutex> g(mu_);
  if (stopping_) return a.code = ErrorCode::InvalidState, a;
  if (mainActive_) return a.code = ErrorCode::Busy, a;
  if (needPage && !pages_->reserve()) return a.code = ErrorCode::Busy, a;
  if (!events_.reserveFinal(false)) {
    if (needPage) pages_->unreserve();
    return a.code = ErrorCode::Busy, a;
  }
  auto op = std::make_shared<OpState>();
  op->id = nextOp_++;
  op->kind = kind;
  op->pageReserved = needPage;
  if (init) init(*op);
  mainActive_ = true;
  queue_.push_back(op);
  recent_.push_back(op);
  if (recent_.size() > 32) recent_.pop_front();
  cv_.notify_all();
  a.op = op->id;
  return a;
}

Accepted ClientImpl::acceptPriority(OpKind kind) {
  Accepted a;
  std::lock_guard<std::mutex> g(mu_);
  if (stopping_) return a.code = ErrorCode::InvalidState, a;
  for (auto& q : queue_)
    if (q->kind == kind) return a.code = ErrorCode::Busy, a;  // already pending
  if (!events_.reserveFinal(true)) return a.code = ErrorCode::Busy, a;
  auto op = std::make_shared<OpState>();
  op->id = nextOp_++;
  op->kind = kind;
  // Every unfinished main operation gets exactly one (cancelled) outcome first.
  if (current_ && current_->kind != OpKind::Forget && current_->kind != OpKind::Suspend) {
    std::lock_guard<std::mutex> og(current_->mu);
    if (!current_->committing) current_->cancel = true;
    current_->cv.notify_all();
  }
  for (auto& q : queue_)
    if (q->kind != OpKind::Forget && q->kind != OpKind::Suspend) q->cancel = true;
  queue_.push_back(op);
  recent_.push_back(op);
  if (recent_.size() > 32) recent_.pop_front();
  cv_.notify_all();
  a.op = op->id;
  return a;
}

Accepted ClientImpl::restoreSession() {
  if (phase_ == kReady) return Accepted{ErrorCode::InvalidState, 0};
  return acceptMain(OpKind::Restore, nullptr, false);
}

Accepted ClientImpl::beginQrLogin() {
  if (phase_ == kReady) return Accepted{ErrorCode::InvalidState, 0};
  return acceptMain(OpKind::QrLogin, nullptr, false);
}

Accepted ClientImpl::provideInput(OpId id, Await what, SecretBuffer* pw) {
  auto op = findOp(id);
  if (!op) {
    if (pw) pw->wipe();
    return Accepted{ErrorCode::UnknownOperation, id};
  }
  std::lock_guard<std::mutex> g(op->mu);
  if (op->finished || op->awaiting != what || op->inputReady) {
    if (pw) pw->wipe();
    return Accepted{ErrorCode::InvalidState, id};
  }
  if (pw) op->password = std::move(*pw);
  op->inputReady = true;
  op->cv.notify_all();
  return Accepted{ErrorCode::Ok, id};
}

Accepted ClientImpl::submitPassword(OpId op, SecretBuffer&& password) {
  SecretBuffer pw(std::move(password));
  return provideInput(op, Await::Password, &pw);
}
Accepted ClientImpl::confirmAccount(OpId op) { return provideInput(op, Await::Confirm, nullptr); }
Accepted ClientImpl::retrySave(OpId op) { return provideInput(op, Await::RetrySave, nullptr); }

Accepted ClientImpl::getDialogs(int32_t folder, const Cursor& cursor, int32_t limit) {
  if (folder != 0 && folder != 1) return Accepted{ErrorCode::InvalidArgument, 0};
  if (limit < 1 || limit > 50) return Accepted{ErrorCode::InvalidArgument, 0};
  if (phase_ != kReady) return Accepted{ErrorCode::InvalidState, 0};
  if (cursor.valid()) {
    const auto& st = *cursor.state_;
    if (st.kind != PageKind::Dialogs || st.folder != folder) return Accepted{ErrorCode::InvalidArgument, 0};
    if (st.generation != dialogsGeneration_.load()) return Accepted{ErrorCode::StaleHandle, 0};
  }
  return acceptMain(OpKind::Dialogs, [&](OpState& op) {
    op.folder = folder;
    op.cursor = cursor;
    op.limit = limit;
  }, true);
}

Accepted ClientImpl::getHistory(PeerKey peer, const Cursor& cursor, int32_t limit) {
  if (limit < 1 || limit > 50 || peer.id == 0) return Accepted{ErrorCode::InvalidArgument, 0};
  if (phase_ != kReady) return Accepted{ErrorCode::InvalidState, 0};
  if (cursor.valid()) {
    const auto& st = *cursor.state_;
    if (st.kind != PageKind::History || st.peer != peer) return Accepted{ErrorCode::InvalidArgument, 0};
    if (st.generation != historyGeneration_.load()) return Accepted{ErrorCode::StaleHandle, 0};
  }
  return acceptMain(OpKind::History, [&](OpState& op) {
    op.peer = peer;
    op.cursor = cursor;
    op.limit = limit;
  }, true);
}

ErrorCode ClientImpl::cancel(OpId id) {
  auto op = findOp(id);
  if (!op) return ErrorCode::UnknownOperation;
  if (op->finished) return ErrorCode::AlreadyFinished;
  std::lock_guard<std::mutex> g(op->mu);
  if (op->committing) return ErrorCode::TooLate;
  if (op->kind == OpKind::Forget || op->kind == OpKind::Suspend) return ErrorCode::TooLate;
  op->cancel = true;
  op->cv.notify_all();
  return ErrorCode::Ok;
}

Accepted ClientImpl::suspend() { return acceptPriority(OpKind::Suspend); }
Accepted ClientImpl::forgetLocal() { return acceptPriority(OpKind::Forget); }

Accepted ClientImpl::logOut() {
  if (phase_ != kReady) return Accepted{ErrorCode::InvalidState, 0};
  return acceptMain(OpKind::LogOut, nullptr, false);
}

bool ClientImpl::nextEvent(Event& out) { return events_.pop(out); }

// ================================================================ worker plumbing

void ClientImpl::workerMain() {
  for (;;) {
    std::shared_ptr<OpState> op;
    {
      std::unique_lock<std::mutex> l(mu_);
      cv_.wait(l, [&] { return stopping_ || !queue_.empty(); });
      if (queue_.empty()) break;  // stopping
      op = queue_.front();
      queue_.pop_front();
      current_ = op;
    }
    run(*op);
    {
      std::lock_guard<std::mutex> g(mu_);
      if (op->kind != OpKind::Forget && op->kind != OpKind::Suspend) mainActive_ = false;
      current_.reset();
    }
  }
}

void ClientImpl::emit(OpState& op, Event&& e) {
  e.op = op.id;
  events_.pushIntermediate(std::move(e));
}

void ClientImpl::finish(OpState& op, Event&& e) {
  e.op = op.id;
  {
    std::lock_guard<std::mutex> g(op.mu);
    op.finished = true;
    op.awaiting = Await::None;
    op.password.wipe();
  }
  if (op.pageReserved && e.type != EventType::PageReady) pages_->unreserve();
  events_.pushFinal(std::move(e));
}

void ClientImpl::fail(OpState& op, Error err) {
  Event e;
  e.type = EventType::OperationFailed;
  e.error = err;
  finish(op, std::move(e));
}

void ClientImpl::invalidatePages(InvalidReason reason) {
  for (uint32_t h : pages_->invalidateAll()) {
    Event e;
    e.type = EventType::PageInvalidated;
    e.pageHandle = h;
    e.reason = reason;
    events_.pushIntermediate(std::move(e));
  }
}

void ClientImpl::run(OpState& op) {
  bool isPriority = op.kind == OpKind::Forget || op.kind == OpKind::Suspend;
  if (op.cancel && !isPriority) {
    if (op.kind == OpKind::QrLogin || op.kind == OpKind::Restore) {
      Event e;
      e.type = EventType::Cancelled;
      e.serverAuth = ServerAuth::None;
      finish(op, std::move(e));
    } else {
      fail(op, ErrorCode::Cancelled);
    }
    return;
  }
  switch (op.kind) {
    case OpKind::Restore: runRestore(op); break;
    case OpKind::QrLogin: runQrLogin(op); break;
    case OpKind::Dialogs: runDialogs(op); break;
    case OpKind::History: runHistory(op); break;
    case OpKind::LogOut: runLogOut(op); break;
    case OpKind::Forget: runForget(op); break;
    case OpKind::Suspend: runSuspend(op); break;
  }
}

bool ClientImpl::waitInput(OpState& op, Await what, uint32_t timeoutMs, ErrorCode& why) {
  std::unique_lock<std::mutex> l(op.mu);
  op.awaiting = what;
  op.inputReady = false;
  uint64_t until = port_.monotonicMs() + timeoutMs;
  while (!op.inputReady) {
    if (op.cancel) {
      op.awaiting = Await::None;
      why = ErrorCode::Cancelled;
      return false;
    }
    if (port_.monotonicMs() >= until) {
      op.awaiting = Await::None;
      why = ErrorCode::DeadlineExceeded;
      return false;
    }
    op.cv.wait_for(l, std::chrono::milliseconds(100));
  }
  op.awaiting = Await::None;
  return true;
}

storage::Record ClientImpl::makeRecord(storage::AuthState st, int64_t selfId, bool finishFlag) {
  storage::Record r;
  r.testDc = cfg_.testDc;
  r.dcId = net_.dc();
  std::memcpy(r.authKey, net_.key().key, 256);
  r.authKeyId = net_.key().id;
  r.selfId = selfId;
  r.state = st;
  r.finish = finishFlag;
  r.saltHint = net_.salt();
  r.timeHint = net_.clock().unixSec();
  return r;
}

void ClientImpl::dropSession(InvalidReason reason, bool wipeStore) {
  phase_ = kNoSession;
  dialogsGeneration_++;
  historyGeneration_++;
  invalidatePages(reason);
  cache_.clear();
  net_.wipe();
  selfId_ = 0;
  if (wipeStore) store_.erase();
}

void ClientImpl::enterReady(OpState& op, const Account& acc) {
  net_.setAuthorized(true);
  net_.setUpdatesHandler(nullptr);  // updates are acked and dropped unparsed
  selfId_ = acc.id;
  cache_.clear();
  phase_ = kReady;
  Event e;
  e.type = EventType::Ready;
  e.selfId = acc.id;
  e.name = acc.name;
  e.usernameOrId = acc.usernameOrId;
  finish(op, std::move(e));
}

static void accountFromUser(const tl::Object* u, int64_t& id, std::string& name, std::string& handle) {
  if (!u || u->id != tl::id::user) return;
  id = (*u)[tl::f::user::id].asLong();
  std::string first((*u)[tl::f::user::first_name].str());
  std::string last((*u)[tl::f::user::last_name].str());
  name = first;
  if (!last.empty()) name += (name.empty() ? "" : " ") + last;
  std::string_view un = (*u)[tl::f::user::username].str();
  handle = un.empty() ? std::to_string(id) : "@" + std::string(un);
}

bool ClientImpl::parseAuthorization(ByteView body, Account& acc, ErrorCode& err) {
  Arena arena;
  tl::Decoder dec(arena, {cfg_.maxTlDepth, cfg_.maxTlObjects});
  tl::Reader r(body);
  const tl::Object* o = dec.decodeObject(r);
  if (!o) {
    err = dec.error();
    return false;
  }
  if (o->id == tl::id::auth_loginTokenSuccess) o = (*o)[tl::f::auth_loginTokenSuccess::authorization].obj();
  if (!o || o->id != tl::id::auth_authorization) {
    err = ErrorCode::ProtocolViolation;
    return false;
  }
  accountFromUser((*o)[tl::f::auth_authorization::user].obj(), acc.id, acc.name, acc.usernameOrId);
  if (!acc.id) {
    err = ErrorCode::ProtocolViolation;
    return false;
  }
  return true;
}

// ================================================================ login

void ClientImpl::abortAuthorized(OpState& op, bool timedOut) {
  (void)timedOut;
  // Fresh deadline without the cancel flag: the server authorization must be
  // terminated even though the operation was cancelled.
  Deadline dl = Deadline::in(port_, 10000);
  ServerAuth result = ServerAuth::Pending;
  auto out = net_.call(ByteView(api::logOut()), dl);
  bool terminated = out.ok();
  if (out.kind == mt::RpcOutcome::Kind::RpcError) {
    auto e = client::mapRpcError(out.errorCode, out.errorMessage);
    terminated = e.code == ErrorCode::SessionRevoked;
  }
  if (terminated) {
    store_.erase();
    result = ServerAuth::Terminated;
  } else {
    // Keep an Unconfirmed record marked "finish" so the next start completes it.
    store_.save(makeRecord(storage::AuthState::Unconfirmed, selfId_, true), false);
  }
  net_.wipe();
  selfId_ = 0;
  Event e;
  e.type = EventType::Cancelled;
  e.serverAuth = result;
  finish(op, std::move(e));
}

ClientImpl::Flow ClientImpl::confirmAndCommit(OpState& op, const Account& acc, bool fromRestore, Error& err) {
  (void)fromRestore;
  Event ask;
  ask.type = EventType::AccountConfirmationRequired;
  ask.name = acc.name;
  ask.usernameOrId = acc.usernameOrId;
  emit(op, std::move(ask));
  ErrorCode why;
  if (!waitInput(op, Await::Confirm, cfg_.interactionTimeoutMs, why)) return Flow::Cancelled;
  for (;;) {
    {
      std::lock_guard<std::mutex> g(op.mu);
      if (op.cancel) return Flow::Cancelled;
      op.committing = true;  // cancel() now answers TooLate
    }
    StorageReason reason = StorageReason::None;
    ErrorCode e = store_.save(makeRecord(storage::AuthState::Active, acc.id, false), false, &reason);
    {
      std::lock_guard<std::mutex> g(op.mu);
      op.committing = false;
    }
    if (e == ErrorCode::Ok) return Flow::Ok;
    Event sp;
    sp.type = EventType::SavePending;
    sp.error.code = e;
    sp.error.storage = reason;
    emit(op, std::move(sp));
    if (!waitInput(op, Await::RetrySave, cfg_.interactionTimeoutMs, why)) return Flow::Cancelled;
  }
  (void)err;
}

void ClientImpl::runQrLogin(OpState& op) {
  // Storage and entropy are checked before any QR is shown (spec 3.1).
  StorageReason reason = StorageReason::None;
  ErrorCode se = store_.checkWritable(&reason);
  if (se != ErrorCode::Ok) {
    Error err;
    err.code = se;
    err.storage = reason;
    fail(op, err);
    return;
  }
  net_.wipe();
  selfId_ = 0;
  bool tokenUpdated = false;
  net_.setUpdatesHandler([&tokenUpdated](const tl::Object& u) {
    auto isLogin = [](const tl::Object* o) { return o && o->id == tl::id::updateLoginToken; };
    if (u.id == tl::id::updateShort) {
      if (isLogin(u[tl::f::updateShort::update].obj())) tokenUpdated = true;
    } else if (u.id == tl::id::updates || u.id == tl::id::updatesCombined) {
      const tl::Vector* v = u.id == tl::id::updates ? u[tl::f::updates::updates].vec()
                                                     : u[tl::f::updatesCombined::updates].vec();
      for (uint32_t i = 0; v && i < v->size(); ++i)
        if (isLogin((*v)[i].obj())) tokenUpdated = true;
    }
  });

  const uint64_t qrUntil = port_.monotonicMs() + cfg_.qrTimeoutMs;
  Deadline qrDl(port_, qrUntil, &op.cancel);
  auto cancelledOrTimeout = [&](bool afterServer) {
    if (afterServer) {
      abortAuthorized(op, !op.cancel);
    } else {
      net_.wipe();
      Event e;
      e.type = EventType::Cancelled;
      e.serverAuth = ServerAuth::None;
      finish(op, std::move(e));
    }
  };

  ErrorCode ce = net_.connectNewKey(cfg_.bootstrapDcId, qrDl);
  if (ce != ErrorCode::Ok) {
    if (ce == ErrorCode::Cancelled || qrDl.expired()) return cancelledOrTimeout(false);
    net_.wipe();
    return fail(op, ce);
  }

  Account acc;
  bool passwordNeeded = false;
  bool authorized = false;
  for (int guard = 0; guard < 64 && !authorized && !passwordNeeded; ++guard) {
    if (op.cancel || qrDl.expired()) return cancelledOrTimeout(false);
    tokenUpdated = false;
    auto out = net_.call(ByteView(api::exportLoginToken(cfg_.apiId, cfg_.apiHash)), qrDl);
    if (out.kind == mt::RpcOutcome::Kind::Failed) {
      if (out.code == ErrorCode::Cancelled || out.code == ErrorCode::DeadlineExceeded)
        return cancelledOrTimeout(false);
      net_.wipe();
      return fail(op, out.code);
    }
    if (out.kind == mt::RpcOutcome::Kind::RpcError) {
      if (out.errorMessage == "SESSION_PASSWORD_NEEDED") {
        passwordNeeded = true;
        break;
      }
      auto e = client::mapRpcError(out.errorCode, out.errorMessage);
      net_.wipe();
      Error err;
      err.code = e.code;
      err.retryAfter = e.retryAfter;
      err.rpcCode = out.errorCode;
      return fail(op, err);
    }
    Arena arena;
    tl::Decoder dec(arena, {cfg_.maxTlDepth, cfg_.maxTlObjects});
    tl::Reader r(out.body.view());
    const tl::Object* o = dec.decodeObject(r);
    if (!o) {
      net_.wipe();
      return fail(op, dec.error());
    }
    if (o->id == tl::id::auth_loginToken) {
      ByteView token = (*o)[tl::f::auth_loginToken::token].bytes();
      int32_t expires = (*o)[tl::f::auth_loginToken::expires].asInt();
      Event q;
      q.type = EventType::QrChanged;
      q.url = "tg://login?token=" + base64Url(token);
      q.expiresIn = expires - net_.clock().unixSec();
      if (q.expiresIn < 1) q.expiresIn = 1;
      if (q.expiresIn > 120) q.expiresIn = 30;
      uint64_t tokenUntil = port_.monotonicMs() + uint64_t(q.expiresIn) * 1000;
      emit(op, std::move(q));
      // Wait for updateLoginToken, token expiry, timeout or cancel.
      while (!tokenUpdated && port_.monotonicMs() < tokenUntil) {
        if (op.cancel || qrDl.expired()) return cancelledOrTimeout(false);
        ErrorCode pe = net_.pump(qrDl.capped(1000));
        if (pe == ErrorCode::Cancelled) return cancelledOrTimeout(false);
        if (pe != ErrorCode::Ok) {
          // Connection dropped: export again on a new connection.
          break;
        }
      }
      continue;
    }
    if (o->id == tl::id::auth_loginTokenMigrateTo) {
      int32_t dc = (*o)[tl::f::auth_loginTokenMigrateTo::dc_id].asInt();
      Bytes token = (*o)[tl::f::auth_loginTokenMigrateTo::token].bytes().toBytes();
      net_.refreshConfig(qrDl);
      ErrorCode me = net_.connectNewKey(dc, qrDl);
      if (me != ErrorCode::Ok) {
        if (me == ErrorCode::Cancelled || qrDl.expired()) return cancelledOrTimeout(false);
        net_.wipe();
        return fail(op, me);
      }
      auto imp = net_.call(ByteView(api::importLoginToken(ByteView(token))), qrDl);
      crypto::secureZero(token.data(), token.size());
      if (imp.kind == mt::RpcOutcome::Kind::RpcError && imp.errorMessage == "SESSION_PASSWORD_NEEDED") {
        passwordNeeded = true;
        break;
      }
      if (!imp.ok()) {
        if (imp.code == ErrorCode::Cancelled || imp.code == ErrorCode::DeadlineExceeded)
          return cancelledOrTimeout(false);
        net_.wipe();
        Error err;
        err.code = imp.kind == mt::RpcOutcome::Kind::RpcError
                       ? client::mapRpcError(imp.errorCode, imp.errorMessage).code
                       : imp.code;
        return fail(op, err);
      }
      ErrorCode pe;
      if (!parseAuthorization(imp.body.view(), acc, pe)) {
        net_.wipe();
        return fail(op, pe);
      }
      authorized = true;
      break;
    }
    if (o->id == tl::id::auth_loginTokenSuccess) {
      ErrorCode pe;
      if (!parseAuthorization(out.body.view(), acc, pe)) {
        net_.wipe();
        return fail(op, pe);
      }
      authorized = true;
      break;
    }
    net_.wipe();
    return fail(op, ErrorCode::ProtocolViolation);
  }

  if (passwordNeeded) {
    int attempt = 0;
    ErrorCode lastError = ErrorCode::Ok;
    bool srpRefreshed = false;
    SecretBuffer password;
    bool havePassword = false;
    for (;;) {
      if (op.cancel) return cancelledOrTimeout(false);
      Deadline dl = opDeadline(op, cfg_.opDeadlineMs);
      auto pw = net_.call(ByteView(api::accountGetPassword()), dl);
      if (!pw.ok()) {
        if (pw.code == ErrorCode::Cancelled) return cancelledOrTimeout(false);
        net_.wipe();
        Error err;
        err.code = pw.kind == mt::RpcOutcome::Kind::RpcError
                       ? client::mapRpcError(pw.errorCode, pw.errorMessage).code
                       : pw.code;
        return fail(op, err);
      }
      Arena arena;
      tl::Decoder dec(arena, {cfg_.maxTlDepth, cfg_.maxTlObjects});
      tl::Reader r(pw.body.view());
      const tl::Object* p = dec.decodeObject(r);
      if (!p || p->id != tl::id::account_password) {
        net_.wipe();
        return fail(op, p ? ErrorCode::ProtocolViolation : dec.error());
      }
      const tl::Object* algo = (*p)[tl::f::account_password::current_algo].obj();
      if (!algo || algo->id != tl::id::passwordKdfAlgoSHA256SHA256PBKDF2HMACSHA512iter100000SHA256ModPow) {
        net_.wipe();
        return fail(op, ErrorCode::SchemaUnsupported);
      }
      auth::SrpParams prm;
      namespace fa = tl::f::passwordKdfAlgoSHA256SHA256PBKDF2HMACSHA512iter100000SHA256ModPow;
      prm.salt1 = (*algo)[fa::salt1].bytes().toBytes();
      prm.salt2 = (*algo)[fa::salt2].bytes().toBytes();
      prm.g = (*algo)[fa::g].asInt();
      prm.p = (*algo)[fa::p].bytes().toBytes();
      prm.srpB = (*p)[tl::f::account_password::srp_B].bytes().toBytes();
      prm.srpId = (*p)[tl::f::account_password::srp_id].asLong();
      std::string hint((*p)[tl::f::account_password::hint].str());

      if (!havePassword) {
        ++attempt;
        Event need;
        need.type = EventType::PasswordNeeded;
        need.hint = hint;
        need.attempt = attempt;
        need.lastError = lastError;
        emit(op, std::move(need));
        ErrorCode why;
        if (!waitInput(op, Await::Password, cfg_.interactionTimeoutMs, why)) return cancelledOrTimeout(false);
        std::lock_guard<std::mutex> g(op.mu);
        password = std::move(op.password);
        havePassword = true;
      }
      Event checking;
      checking.type = EventType::PasswordChecking;
      emit(op, std::move(checking));
      uint64_t srpUntil = port_.monotonicMs() + cfg_.srpTimeoutMs;
      uint64_t lastYield = port_.monotonicMs();
      auto yield = [&]() {
        uint64_t now = port_.monotonicMs();
        if (now - lastYield >= 40) {
          port_.yield();
          lastYield = port_.monotonicMs();
        }
        return !op.cancel && port_.monotonicMs() < srpUntil;
      };
      auto rng = [this](uint8_t* b, size_t n) { return port_.random(b, n); };
      auth::SrpResult srp = auth::computeSrp(prm, ByteView(password.data(), password.size()), rng, yield);
      if (srp.code != ErrorCode::Ok) {
        password.wipe();
        if (op.cancel || srp.code == ErrorCode::Cancelled) {
          if (op.cancel) return cancelledOrTimeout(false);
          net_.wipe();
          return fail(op, ErrorCode::DeadlineExceeded);
        }
        net_.wipe();
        return fail(op, srp.code);
      }
      auto chk = net_.call(ByteView(api::checkPassword(prm.srpId, ByteView(srp.a), ByteView(srp.m1))),
                           opDeadline(op, cfg_.opDeadlineMs));
      if (chk.ok()) {
        password.wipe();
        ErrorCode pe;
        if (!parseAuthorization(chk.body.view(), acc, pe)) {
          net_.wipe();
          return fail(op, pe);
        }
        authorized = true;
        break;
      }
      if (chk.kind == mt::RpcOutcome::Kind::RpcError) {
        if (chk.errorMessage == "SRP_ID_INVALID" && !srpRefreshed) {
          srpRefreshed = true;  // refresh parameters once, keep the password
          continue;
        }
        auto e = client::mapRpcError(chk.errorCode, chk.errorMessage);
        if (e.code == ErrorCode::PasswordInvalid) {
          password.wipe();
          havePassword = false;
          lastError = ErrorCode::PasswordInvalid;
          srpRefreshed = false;
          continue;
        }
        password.wipe();
        net_.wipe();
        Error err;
        err.code = e.code;
        err.retryAfter = e.retryAfter;
        err.rpcCode = chk.errorCode;
        return fail(op, err);
      }
      password.wipe();
      if (chk.code == ErrorCode::Cancelled) return cancelledOrTimeout(false);
      net_.wipe();
      return fail(op, chk.code);
    }
  }

  if (!authorized) {
    net_.wipe();
    return fail(op, ErrorCode::ProtocolViolation);
  }

  // The server created an authorization: persist it as Unconfirmed at once so a
  // power loss cannot leave an unknown session behind (spec 3.1).
  selfId_ = acc.id;
  net_.setUpdatesHandler(nullptr);
  store_.save(makeRecord(storage::AuthState::Unconfirmed, acc.id, false), true);
  if (op.cancel) return abortAuthorized(op, false);
  Error err;
  Flow f = confirmAndCommit(op, acc, false, err);
  if (f == Flow::Cancelled) return abortAuthorized(op, !op.cancel);
  enterReady(op, acc);
}

// ================================================================ restore / logout

ErrorCode ClientImpl::finishLogout(const Deadline& dl) {
  auto out = net_.call(ByteView(api::logOut()), dl);
  bool done = out.ok();
  if (out.kind == mt::RpcOutcome::Kind::RpcError)
    done = client::mapRpcError(out.errorCode, out.errorMessage).code == ErrorCode::SessionRevoked;
  if (!done) return out.kind == mt::RpcOutcome::Kind::Failed ? out.code : ErrorCode::NetworkUnavailable;
  store_.erase();
  net_.wipe();
  return ErrorCode::Ok;
}

void ClientImpl::runRestore(OpState& op) {
  storage::Record rec;
  storage::LoadResult lr = store_.load(rec);
  if (lr.code != ErrorCode::Ok) {
    Error err;
    err.code = lr.code;
    err.storage = lr.reason;
    return fail(op, err);
  }
  if (rec.testDc != cfg_.testDc) {
    rec.wipe();
    return fail(op, ErrorCode::StorageForeign);
  }
  mt::AuthKey key;
  key.set(rec.authKey);
  if (key.id != rec.authKeyId) {
    rec.wipe();
    key.wipe();
    return fail(op, ErrorCode::StorageCorrupt);
  }
  net_.clock().setHint(rec.timeHint);
  Deadline dl = opDeadline(op, cfg_.opDeadlineMs);
  ErrorCode ce = net_.connectWithKey(rec.dcId, key, rec.saltHint, dl);
  key.wipe();
  int64_t storedSelf = rec.selfId;
  storage::AuthState state = rec.state;
  bool finishFlag = rec.finish;
  rec.wipe();
  if (ce != ErrorCode::Ok) {
    net_.wipe();
    return fail(op, ce == ErrorCode::Cancelled ? ErrorCode::Cancelled : ErrorCode::NetworkUnavailable);
  }
  selfId_ = storedSelf;

  if (state == storage::AuthState::LogoutPending || (state == storage::AuthState::Unconfirmed && finishFlag)) {
    ErrorCode e = finishLogout(dl);
    net_.wipe();
    return fail(op, e == ErrorCode::Ok ? ErrorCode::NoSession : e);
  }

  auto out = net_.call(ByteView(api::getUsersSelf()), dl);
  if (!out.ok()) {
    ErrorCode code = out.code;
    Error err;
    if (out.kind == mt::RpcOutcome::Kind::RpcError) {
      auto e = client::mapRpcError(out.errorCode, out.errorMessage);
      code = e.code;
      err.retryAfter = e.retryAfter;
      err.rpcCode = out.errorCode;
    }
    if (code == ErrorCode::SessionRevoked) {
      dropSession(InvalidReason::SessionRevoked, true);
    } else {
      net_.wipe();
    }
    err.code = code;
    return fail(op, err);
  }
  Arena arena;
  tl::Decoder dec(arena, {cfg_.maxTlDepth, cfg_.maxTlObjects});
  tl::Reader r(out.body.view());
  const tl::Vector* users = dec.decodeObjectVector(r);
  Account acc;
  if (users && users->size() > 0) accountFromUser((*users)[0].obj(), acc.id, acc.name, acc.usernameOrId);
  if (!acc.id) {
    net_.wipe();
    return fail(op, users ? ErrorCode::ProtocolViolation : dec.error());
  }
  if (acc.id != storedSelf) {
    net_.wipe();
    return fail(op, ErrorCode::AccountMismatch);
  }
  if (state == storage::AuthState::Unconfirmed) {
    Error err;
    Flow f = confirmAndCommit(op, acc, true, err);
    if (f == Flow::Cancelled) return abortAuthorized(op, !op.cancel);
  }
  enterReady(op, acc);
}

void ClientImpl::runLogOut(OpState& op) {
  // Persist intent first and close data access (spec 3.4).
  StorageReason reason;
  store_.save(makeRecord(storage::AuthState::LogoutPending, selfId_, false), false, &reason);
  phase_ = kNoSession;
  dialogsGeneration_++;
  historyGeneration_++;
  invalidatePages(InvalidReason::LoggedOut);
  cache_.clear();
  ErrorCode e = finishLogout(Deadline::in(port_, cfg_.opDeadlineMs));
  if (e != ErrorCode::Ok) {
    net_.wipe();
    return fail(op, e);  // LogoutPending stays; the next restore completes it
  }
  selfId_ = 0;
  Event ev;
  ev.type = EventType::LoggedOut;
  finish(op, std::move(ev));
}

void ClientImpl::runForget(OpState& op) {
  dropSession(InvalidReason::Forgotten, false);
  ErrorCode e = store_.erase();
  if (e != ErrorCode::Ok) return fail(op, e);
  Event ev;
  ev.type = EventType::Forgotten;
  finish(op, std::move(ev));
}

void ClientImpl::runSuspend(OpState& op) {
  phase_ = kNoSession;
  dialogsGeneration_++;
  historyGeneration_++;
  invalidatePages(InvalidReason::Suspended);
  cache_.clear();
  net_.wipe();
  selfId_ = 0;
  Event ev;
  ev.type = EventType::Suspended;
  finish(op, std::move(ev));
}

}  // namespace tgr
