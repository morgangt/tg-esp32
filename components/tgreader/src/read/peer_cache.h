// RAM cache of peers of the current session: access hashes (never persisted,
// spec 5.2), display names and kinds.
#pragma once

#include <string>
#include <unordered_map>

#include "api/requests.h"
#include "tgreader/types.h"
#include "tl/decoder.h"

namespace tgr::read {

struct PeerEntry {
  PeerType type = PeerType::User;
  int64_t id = 0;
  int64_t accessHash = 0;
  bool hasHash = false;   // full (non-min) hash known
  bool bot = false;
  bool deleted = false;
  bool self = false;
  ChatKind kind = ChatKind::Private;
  std::string name;
  // Context for inputPeer*FromMessage when only a min object was seen.
  bool hasCtx = false;
  PeerKey ctxPeer;
  int32_t ctxMsgId = 0;
};

PeerKey peerFromTl(const tl::Object* peer);  // peerUser / peerChat / peerChannel

class PeerCache {
 public:
  static constexpr size_t kMaxEntries = 2048;
  void clear() { map_.clear(); }
  void absorbUser(const tl::Object* u);
  void absorbChat(const tl::Object* c);
  void absorbUsers(const tl::Vector* v);
  void absorbChats(const tl::Vector* v);
  // Records that `who` was seen in message `msgId` of `where`.
  void noteContext(PeerKey who, PeerKey where, int32_t msgId);
  const PeerEntry* find(PeerKey k) const;
  // Builds an InputPeer; false -> PeerUnavailable. A zero hash is never used.
  bool inputPeer(PeerKey k, int64_t selfId, api::InputPeer& out) const;
  size_t size() const { return map_.size(); }

 private:
  static uint64_t key(PeerKey k) { return (uint64_t(k.id) << 2) ^ uint64_t(k.type); }
  PeerEntry& slot(PeerKey k);
  std::unordered_map<uint64_t, PeerEntry> map_;
};

}  // namespace tgr::read
