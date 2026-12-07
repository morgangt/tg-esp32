// Connection management on the worker: DC selection, auth keys, wrappers,
// retry budget and Telegram error mapping (spec 6.5, 7.1, 7.3).
#pragma once

#include <map>
#include <memory>
#include <string>
#include <vector>

#include "api/requests.h"
#include "mtproto/session.h"
#include "tgreader/client.h"

namespace tgr::client {

struct RpcErr {
  ErrorCode code = ErrorCode::Internal;
  int32_t retryAfter = 0;
  int32_t migrateDc = 0;
  bool transient = false;
};

RpcErr mapRpcError(int32_t code, const std::string& msg);

class Net {
 public:
  Net(Port& port, const Config& cfg);
  ~Net();

  void close();
  void wipe();  // close and wipe the key from RAM

  // New auth key on `dcId` (login).
  ErrorCode connectNewKey(int32_t dcId, const Deadline& dl);
  // Existing key (restore).
  ErrorCode connectWithKey(int32_t dcId, const mt::AuthKey& key, uint64_t salt, const Deadline& dl);

  // Invokes a query; wraps it with invokeWithLayer(initConnection) on the first
  // request of each connection and with invokeWithoutUpdates once authorized.
  // Reconnects after network failures (<= 2 times) and retries transient
  // server errors within the deadline.
  mt::RpcOutcome call(ByteView query, const Deadline& dl);

  ErrorCode pump(const Deadline& wait);
  void setUpdatesHandler(std::function<void(const tl::Object&)> h);

  void setAuthorized(bool v) { authorized_ = v; }
  bool authorized() const { return authorized_; }
  bool hasKey() const { return session_ && session_->authKey().valid; }
  int32_t dc() const { return dcId_; }
  const mt::AuthKey& key() const;
  uint64_t salt() const { return session_ ? session_->salt() : 0; }
  mt::Clock& clock() { return clock_; }
  bool testDc() const { return cfg_.testDc; }

  // Refreshes DC addresses with help.getConfig on the current connection.
  void refreshConfig(const Deadline& dl);

 private:
  bool open(int32_t dcId, const Deadline& dl);
  mt::SessionLimits limits() const;

  Port& port_;
  const Config& cfg_;
  mt::Clock clock_;
  std::unique_ptr<mt::Session> session_;
  int32_t dcId_ = 0;
  bool inited_ = false;
  bool authorized_ = false;
  std::function<void(const tl::Object&)> updates_;
  std::map<int32_t, std::vector<mt::DcEndpoint>> endpoints_;
  std::vector<mt::RsaKey> rsa_;
  api::InitParams init_;
};

}  // namespace tgr::client
