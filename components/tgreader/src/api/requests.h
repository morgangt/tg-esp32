// Request builders for the RPC methods of appendix A.
#pragma once

#include <string>
#include <vector>

#include "core/bytes.h"
#include "tl/tl.h"

namespace tgr::api {

struct InitParams {
  int32_t apiId = 0;
  std::string deviceModel, systemVersion, appVersion, systemLangCode, langCode;
};

struct InputPeer {
  enum class Kind : uint8_t { Empty, Self, Chat, User, Channel, UserFromMessage, ChannelFromMessage };
  Kind kind = Kind::Empty;
  int64_t id = 0;
  int64_t accessHash = 0;
  // *FromMessage: the containing peer (chat/channel with its hash) and message id
  Kind ctxKind = Kind::Empty;
  int64_t ctxId = 0;
  int64_t ctxHash = 0;
  int32_t msgId = 0;
};

void writeInputPeer(tl::Writer& w, const InputPeer& p);

Bytes wrapInit(const InitParams& p, ByteView query);           // invokeWithLayer(initConnection(q))
Bytes wrapWithoutUpdates(ByteView query);                      // invokeWithoutUpdates(q)
Bytes helpGetConfig();
Bytes exportLoginToken(int32_t apiId, const std::string& apiHash);
Bytes importLoginToken(ByteView token);
Bytes accountGetPassword();
Bytes checkPassword(int64_t srpId, ByteView a, ByteView m1);
Bytes logOut();
Bytes getUsersSelf();
Bytes getDialogs(int32_t folder, int32_t offsetDate, int32_t offsetId, const InputPeer& offsetPeer,
                 int32_t limit);
Bytes getHistory(const InputPeer& peer, int32_t offsetId, int32_t limit);

}  // namespace tgr::api
