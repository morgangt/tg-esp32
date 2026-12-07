#include "read/peer_cache.h"

namespace tgr::read {

PeerKey peerFromTl(const tl::Object* p) {
  PeerKey k;
  if (!p) return k;
  if (p->id == tl::id::peerUser) {
    k.type = PeerType::User;
    k.id = (*p)[tl::f::peerUser::user_id].asLong();
  } else if (p->id == tl::id::peerChat) {
    k.type = PeerType::Chat;
    k.id = (*p)[tl::f::peerChat::chat_id].asLong();
  } else if (p->id == tl::id::peerChannel) {
    k.type = PeerType::Channel;
    k.id = (*p)[tl::f::peerChannel::channel_id].asLong();
  }
  return k;
}

PeerEntry& PeerCache::slot(PeerKey k) {
  if (map_.size() >= kMaxEntries && map_.find(key(k)) == map_.end()) map_.clear();
  PeerEntry& e = map_[key(k)];
  e.type = k.type;
  e.id = k.id;
  return e;
}

void PeerCache::absorbUser(const tl::Object* u) {
  if (!u) return;
  namespace f = tl::f::user;
  if (u->id == tl::id::userEmpty) {
    PeerEntry& e = slot({PeerType::User, (*u)[tl::f::userEmpty::id].asLong()});
    e.deleted = true;
    return;
  }
  if (u->id != tl::id::user) return;
  PeerKey k{PeerType::User, (*u)[f::id].asLong()};
  if (!k.id) return;
  PeerEntry& e = slot(k);
  bool min = (*u)[f::min].asBool();
  const tl::Value& h = (*u)[f::access_hash];
  if (h.present() && h.asLong() != 0) {
    // A min object never overwrites a known full hash (spec 5.2).
    if (!min || !e.hasHash) {
      e.accessHash = h.asLong();
      e.hasHash = !min;
    }
  }
  e.bot = (*u)[f::bot].asBool();
  e.deleted = (*u)[f::deleted].asBool();
  e.self = (*u)[f::self].asBool();
  e.kind = e.bot ? ChatKind::Bot : ChatKind::Private;
  std::string first((*u)[f::first_name].str()), last((*u)[f::last_name].str());
  std::string name = first;
  if (!last.empty()) name += (name.empty() ? "" : " ") + last;
  if (!name.empty() || !min) e.name = name;
}

void PeerCache::absorbChat(const tl::Object* c) {
  if (!c) return;
  if (c->id == tl::id::chat) {
    PeerEntry& e = slot({PeerType::Chat, (*c)[tl::f::chat::id].asLong()});
    e.kind = ChatKind::Group;
    e.name = std::string((*c)[tl::f::chat::title].str());
    e.hasHash = true;  // basic groups need no hash
  } else if (c->id == tl::id::chatForbidden) {
    PeerEntry& e = slot({PeerType::Chat, (*c)[tl::f::chatForbidden::id].asLong()});
    e.kind = ChatKind::Group;
    e.name = std::string((*c)[tl::f::chatForbidden::title].str());
    e.hasHash = true;
  } else if (c->id == tl::id::chatEmpty) {
    slot({PeerType::Chat, (*c)[tl::f::chatEmpty::id].asLong()}).kind = ChatKind::Group;
  } else if (c->id == tl::id::channel) {
    namespace f = tl::f::channel;
    PeerEntry& e = slot({PeerType::Channel, (*c)[f::id].asLong()});
    bool min = (*c)[f::min].asBool();
    const tl::Value& h = (*c)[f::access_hash];
    if (h.present() && h.asLong() != 0 && (!min || !e.hasHash)) {
      e.accessHash = h.asLong();
      e.hasHash = !min;
    }
    e.kind = (*c)[f::megagroup].asBool() || (*c)[f::gigagroup].asBool() ? ChatKind::Supergroup : ChatKind::Channel;
    e.name = std::string((*c)[f::title].str());
  } else if (c->id == tl::id::channelForbidden) {
    namespace f = tl::f::channelForbidden;
    PeerEntry& e = slot({PeerType::Channel, (*c)[f::id].asLong()});
    int64_t h = (*c)[f::access_hash].asLong();
    if (h) {
      e.accessHash = h;
      e.hasHash = true;
    }
    e.kind = (*c)[f::megagroup].asBool() ? ChatKind::Supergroup : ChatKind::Channel;
    e.name = std::string((*c)[f::title].str());
  }
}

void PeerCache::absorbUsers(const tl::Vector* v) {
  for (uint32_t i = 0; v && i < v->size(); ++i) absorbUser((*v)[i].obj());
}

void PeerCache::absorbChats(const tl::Vector* v) {
  for (uint32_t i = 0; v && i < v->size(); ++i) absorbChat((*v)[i].obj());
}

void PeerCache::noteContext(PeerKey who, PeerKey where, int32_t msgId) {
  if (!who.id || !where.id || who == where) return;
  auto it = map_.find(key(who));
  if (it == map_.end() || it->second.hasHash) return;
  auto ctx = map_.find(key(where));
  if (ctx == map_.end() || !ctx->second.hasHash) return;  // context must itself be addressable
  it->second.hasCtx = true;
  it->second.ctxPeer = where;
  it->second.ctxMsgId = msgId;
}

const PeerEntry* PeerCache::find(PeerKey k) const {
  auto it = map_.find(key(k));
  return it == map_.end() ? nullptr : &it->second;
}

static void basic(const PeerEntry& e, api::InputPeer::Kind& kind, int64_t& id, int64_t& hash) {
  id = e.id;
  hash = e.accessHash;
  kind = e.type == PeerType::User ? api::InputPeer::Kind::User
         : e.type == PeerType::Chat ? api::InputPeer::Kind::Chat
                                    : api::InputPeer::Kind::Channel;
}

bool PeerCache::inputPeer(PeerKey k, int64_t selfId, api::InputPeer& out) const {
  out = api::InputPeer();
  if (k.type == PeerType::User && k.id == selfId && selfId) {
    out.kind = api::InputPeer::Kind::Self;
    return true;
  }
  if (k.type == PeerType::Chat) {  // basic groups are addressed by id alone
    out.kind = api::InputPeer::Kind::Chat;
    out.id = k.id;
    return true;
  }
  const PeerEntry* e = find(k);
  if (!e) return false;
  if (e->hasHash && e->accessHash != 0) {
    basic(*e, out.kind, out.id, out.accessHash);
    return true;
  }
  if (e->hasCtx) {
    const PeerEntry* c = find(e->ctxPeer);
    if (!c || (c->type != PeerType::Chat && (!c->hasHash || c->accessHash == 0))) return false;
    out.kind = k.type == PeerType::User ? api::InputPeer::Kind::UserFromMessage
                                        : api::InputPeer::Kind::ChannelFromMessage;
    out.id = k.id;
    out.msgId = e->ctxMsgId;
    basic(*c, out.ctxKind, out.ctxId, out.ctxHash);
    return true;
  }
  return false;
}

}  // namespace tgr::read
