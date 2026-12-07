// MTProto 2.0 encrypted session over one TCP connection (spec 7.1).
#pragma once

#include <cstdint>
#include <functional>
#include <string>

#include "core/deadline.h"
#include "core/memory.h"
#include "mtproto/builtin.h"
#include "mtproto/transport.h"
#include "tgreader/types.h"
#include "tl/decoder.h"

namespace tgr::mt {

// Server time derived from msg_id of server messages (no SNTP needed).
class Clock {
 public:
  explicit Clock(Port& port);
  int64_t unixMs() const;
  int32_t unixSec() const { return int32_t(unixMs() / 1000); }
  void syncUnixSec(int64_t serverSec);
  void syncFromMsgId(uint64_t serverMsgId) { syncUnixSec(int64_t(serverMsgId >> 32)); }
  bool synced() const { return synced_; }
  void setHint(int64_t unixSec);  // persisted hint, used before the first sync

 private:
  Port& port_;
  int64_t offsetMs_;
  bool synced_ = false;
};

struct AuthKey {
  uint8_t key[256] = {0};
  uint64_t id = 0;
  bool valid = false;
  void set(const uint8_t k[256]);
  void wipe();
};

struct SessionLimits {
  uint32_t maxFrame = 512 * 1024;
  uint32_t maxInflated = 1024 * 1024;
  tl::DecodeLimits decode;
};

struct RpcOutcome {
  enum class Kind : uint8_t { Ok, RpcError, Failed };
  Kind kind = Kind::Failed;
  ErrorCode code = ErrorCode::Internal;  // for Failed
  LargeBuf body;                         // Ok: boxed result object
  int32_t errorCode = 0;                 // RpcError
  std::string errorMessage;              // RpcError
  int resends = 0;
  bool ok() const { return kind == Kind::Ok; }
};

class Session {
 public:
  Session(Port& port, Clock& clock, SessionLimits limits);
  ~Session();

  bool connect(const DcEndpoint& dc, uint32_t timeoutMs);
  void close();
  bool connected() const { return transport_.connected(); }
  void setAuthKey(const AuthKey& key, uint64_t salt);
  const AuthKey& authKey() const { return key_; }
  uint64_t salt() const { return salt_; }
  void newSessionId();

  // Sends `body` as a content-related message and waits for its rpc_result.
  // Handles service messages, salts, time sync and up to `maxResends`
  // protocol-level resends (spec 7.3).
  RpcOutcome invoke(ByteView body, const Deadline& dl, int maxResends = 2);

  // Waits up to `wait` for incoming service messages / updates (QR login).
  ErrorCode pump(const Deadline& wait);

  // Updates handler (login only). When unset, updates are acked and dropped
  // without parsing.
  std::function<void(const tl::Object&)> onUpdates;

  // ---- unencrypted messages (key exchange) ----
  NetStatus sendPlain(ByteView body);
  ErrorCode recvPlain(LargeBuf& body, const Deadline& dl);
  uint64_t nextMsgId();

  Clock& clock() { return clock_; }
  Port& port() { return port_; }

 private:
  enum class Proc : uint8_t { None, Result, Resend, Fatal };
  struct Pending {
    uint64_t msgId = 0;
    RpcOutcome* out = nullptr;
    bool done = false;
    bool resend = false;
    bool resetSession = false;
    ErrorCode fatal = ErrorCode::Ok;
    bool tooLarge = false;
  };

  NetStatus sendEncrypted(ByteView body, bool contentRelated, uint64_t& msgId);
  ErrorCode readAndProcess(const Deadline& wait, Pending* p, bool& gotFrame);
  ErrorCode processPlaintext(uint8_t* data, size_t len, Pending* p);
  ErrorCode processMessage(uint64_t msgId, int32_t seqno, ByteView body, Pending* p, int depth);
  ErrorCode processOversize(size_t len, Pending* p, const Deadline& dl);
  bool rememberMsgId(uint64_t id);
  void sendAcks();
  void computeKeyIv(const uint8_t msgKey[16], bool incoming, uint8_t key[32], uint8_t iv[32]) const;
  bool inflate(ByteView packed, LargeBuf& out);

  Port& port_;
  Clock& clock_;
  SessionLimits lim_;
  Transport transport_;
  AuthKey key_;
  uint64_t salt_ = 0;
  uint64_t sessionId_ = 0;
  uint32_t seqCount_ = 0;
  uint64_t lastMsgId_ = 0;
  static constexpr size_t kSeen = 256;
  uint64_t seen_[kSeen] = {0};
  size_t seenPos_ = 0;
  uint64_t seenMin_ = 0;
  uint64_t acks_[32] = {0};
  size_t ackCount_ = 0;
  LargeBuf frame_;
};

// Creates a permanent auth key on the connected DC (spec 7.1).
struct HandshakeResult {
  ErrorCode code = ErrorCode::Ok;
  AuthKey key;
  uint64_t salt = 0;
};
HandshakeResult createAuthKey(Session& s, int32_t dcId, bool testDc, const std::vector<RsaKey>& keys,
                              const Deadline& dl);

}  // namespace tgr::mt
