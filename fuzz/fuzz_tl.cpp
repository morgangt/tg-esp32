// F1: TL decoder + peer cache + message model on arbitrary server bytes.
#include <memory>

#include "client/internal.h"
#include "read/model.h"
#include "read/peer_cache.h"
#include "tl/decoder.h"
#include "tl/gen/tl_gen.h"

using namespace tgr;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  ByteView in(data, size);
  Arena arena;
  tl::Decoder dec(arena, {});
  tl::Reader r(in);
  const tl::Object* top = nullptr;
  const tl::Vector* vec = nullptr;
  if (r.peekU32() == tl::kVector) vec = dec.decodeObjectVector(r);
  else top = dec.decodeObject(r);

  read::PeerCache cache;
  Strings strings;
  auto tracker = std::make_shared<PageTracker>();
  PageImpl page(PageKind::History, tracker);
  read::MsgCtx ctx{page, cache, strings, 1, 1700000000};

  auto visit = [&](const tl::Object* o) {
    if (!o) return;
    if (o->is(tl::id::user)) cache.absorbUser(o);
    else if (o->is(tl::id::channel) || o->is(tl::id::chat)) cache.absorbChat(o);
    else if (o->is(tl::id::message) || o->is(tl::id::messageService) || o->is(tl::id::messageEmpty)) {
      Message m;
      read::buildMessage(ctx, o, m);
      bool hidden = false;
      (void)read::previewOf(o, strings, hidden);
    } else if (o->is(tl::id::messages_messages) || o->is(tl::id::messages_messagesSlice) ||
               o->is(tl::id::messages_channelMessages)) {
      // all three start with ... messages, chats, users at different indexes: absorb generically
      const tl::CtorDesc& cd = tl::kCtors[o->ctor];
      for (uint16_t i = 0; i < cd.paramCount; ++i) {
        const tl::Vector* v = (*o)[i].vec();
        if (!v) continue;
        for (uint32_t k = 0; k < v->size(); ++k) {
          const tl::Object* e = (*v)[k].obj();
          if (!e) continue;
          if (e->is(tl::id::user)) cache.absorbUser(e);
          else if (e->is(tl::id::channel) || e->is(tl::id::chat)) cache.absorbChat(e);
        }
      }
      for (uint16_t i = 0; i < cd.paramCount; ++i) {
        const tl::Vector* v = (*o)[i].vec();
        if (!v) continue;
        for (uint32_t k = 0; k < v->size(); ++k) {
          const tl::Object* e = (*v)[k].obj();
          if (e && (e->is(tl::id::message) || e->is(tl::id::messageService))) {
            Message m;
            read::buildMessage(ctx, e, m);
          }
        }
      }
    }
  };
  visit(top);
  if (vec)
    for (uint32_t i = 0; i < vec->size(); ++i) visit((*vec)[i].obj());
  for (uint64_t id = 0; id < 4; ++id) {
    api::InputPeer ip;
    cache.inputPeer({PeerType::User, int64_t(id)}, 1, ip);
    cache.inputPeer({PeerType::Channel, int64_t(id)}, 1, ip);
  }
  return 0;
}
