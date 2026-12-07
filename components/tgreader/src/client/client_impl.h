#pragma once

#include <atomic>
#include <condition_variable>
#include <deque>
#include <memory>
#include <mutex>
#include <string>

#include "client/internal.h"
#include "client/net.h"
#include "read/peer_cache.h"
#include "storage/session_store.h"
#include "tgreader/client.h"
#include "tl/decoder.h"

namespace tgr {

class ClientImpl final : public TgClient {
 public:
  ClientImpl(const Config& cfg, Port& port);
  ~ClientImpl() override;

  Accepted restoreSession() override;
  Accepted beginQrLogin() override;
  Accepted submitPassword(OpId op, SecretBuffer&& password) override;
  Accepted confirmAccount(OpId op) override;
  Accepted retrySave(OpId op) override;
  Accepted getDialogs(int32_t folder, const Cursor& cursor, int32_t limit) override;
  Accepted getHistory(PeerKey peer, const Cursor& cursor, int32_t limit) override;
  ErrorCode cancel(OpId op) override;
  Accepted suspend() override;
  Accepted logOut() override;
  Accepted forgetLocal() override;
  bool nextEvent(Event& out) override;

  void start();

 private:
  enum Phase : uint8_t { kNoSession = 0, kReady = 1 };

  // ---- owner side ----
  Accepted acceptMain(OpKind kind, const std::function<void(OpState&)>& init, bool needPage);
  Accepted acceptPriority(OpKind kind);
  Accepted provideInput(OpId id, Await what, SecretBuffer* pw);
  std::shared_ptr<OpState> findOp(OpId id);

  // ---- worker ----
  void workerMain();
  void run(OpState& op);
  void runRestore(OpState& op);
  void runQrLogin(OpState& op);
  void runLogOut(OpState& op);
  void runForget(OpState& op);
  void runSuspend(OpState& op);
  void runDialogs(OpState& op);
  void runHistory(OpState& op);

  struct Account {
    int64_t id = 0;
    std::string name;
    std::string usernameOrId;
  };
  enum class Flow : uint8_t { Ok, Cancelled, Failed };
  Flow confirmAndCommit(OpState& op, const Account& acc, bool fromRestore, Error& err);
  void abortAuthorized(OpState& op, bool timedOut);
  bool parseAuthorization(ByteView body, Account& acc, ErrorCode& err);
  bool waitInput(OpState& op, Await what, uint32_t timeoutMs, ErrorCode& why);
  storage::Record makeRecord(storage::AuthState st, int64_t selfId, bool finish);
  void enterReady(OpState& op, const Account& acc);
  void dropSession(InvalidReason reason, bool wipeStore);
  ErrorCode finishLogout(const Deadline& dl);
  Deadline opDeadline(OpState& op, uint32_t ms) { return Deadline::in(port_, ms, &op.cancel); }

  void emit(OpState& op, Event&& e);
  void finish(OpState& op, Event&& e);
  void fail(OpState& op, Error err);
  void fail(OpState& op, ErrorCode code) {
    Error e;
    e.code = code;
    fail(op, e);
  }
  void invalidatePages(InvalidReason reason);
  void logDecodeError(const tl::Decoder& dec);

  Config cfg_;
  Port& port_;
  EventQueue events_;
  std::shared_ptr<PageTracker> pages_;

  std::mutex mu_;
  std::condition_variable cv_;
  std::deque<std::shared_ptr<OpState>> queue_;
  std::shared_ptr<OpState> current_;
  std::deque<std::shared_ptr<OpState>> recent_;
  OpId nextOp_ = 1;
  bool stopping_ = false;
  bool mainActive_ = false;
  std::atomic<uint8_t> phase_{kNoSession};
  std::atomic<uint32_t> dialogsGeneration_{1};
  std::atomic<uint32_t> historyGeneration_{1};
  std::unique_ptr<Task> worker_;

  // worker-owned state
  client::Net net_;
  storage::SessionStore store_;
  read::PeerCache cache_;
  int64_t selfId_ = 0;
};

}  // namespace tgr
