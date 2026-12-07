// Reading operations: dialog list and history pages (spec 5.1, 5.3, 7.2, 7.3).
#include <algorithm>
#include <cstdio>

#include "client/client_impl.h"
#include "read/model.h"

namespace tgr {

namespace {

const int32_t kLimitSteps[] = {50, 25, 13, 7, 4, 2, 1};

int32_t smallerLimit(int32_t current) {
  for (int32_t s : kLimitSteps)
    if (s < current) return s;
  return 0;
}

bool contains(const std::vector<PeerKey>* v, PeerKey k) {
  return v && std::find(v->begin(), v->end(), k) != v->end();
}

}  // namespace

void ClientImpl::logDecodeError(const tl::Decoder& dec) {
  char buf[96];
  std::snprintf(buf, sizeof buf, "TL decode failed: %s (unknown constructor %08x)", errorName(dec.error()),
                unsigned(dec.unknownId()));
  port_.log(1, buf);
}

void ClientImpl::runDialogs(OpState& op) {
  const Cursor::State* cur = op.cursor.state_.get();
  uint32_t gen;
  if (!cur) {
    gen = ++dialogsGeneration_;  // a fresh first page starts a new list generation
  } else {
    gen = dialogsGeneration_.load();
    if (cur->generation != gen) return fail(op, ErrorCode::StaleHandle);
  }
  Deadline dl = opDeadline(op, cfg_.opDeadlineMs);

  int32_t offDate = cur ? cur->offsetDate : 0;
  int32_t offId = cur ? cur->offsetId : 0;
  PeerKey offPeer = cur ? cur->offsetPeer : PeerKey();
  auto pinned = std::make_shared<std::vector<PeerKey>>();
  if (cur && cur->pinned) *pinned = *cur->pinned;
  const std::vector<PeerKey>* seam = cur && cur->lastPage ? cur->lastPage.get() : nullptr;

  auto page = std::make_unique<PageImpl>(PageKind::Dialogs, pages_);
  struct Row {
    Dialog d;
    std::string title, preview;
  };
  std::vector<Row> rows;
  std::vector<PeerKey> seen;
  bool end = false;
  int32_t limit = op.limit;
  int attempts = 0;

  for (int fetch = 0; fetch < 3 && rows.empty() && !end; ++fetch) {
    api::InputPeer ip;
    if (offPeer.id && !cache_.inputPeer(offPeer, selfId_, ip)) return fail(op, ErrorCode::PeerUnavailable);
    mt::RpcOutcome out;
    LargeBuf body;
    Arena arena(16 * 1024);
    const tl::Object* resp = nullptr;
    for (;;) {
      if (++attempts > 9) return fail(op, ErrorCode::ResourceLimit);
      out = net_.call(ByteView(api::getDialogs(op.folder, offDate, offId, ip, limit)), dl);
      if (out.kind == mt::RpcOutcome::Kind::RpcError) {
        auto e = client::mapRpcError(out.errorCode, out.errorMessage);
        if (e.code == ErrorCode::SessionRevoked) dropSession(InvalidReason::SessionRevoked, true);
        Error err;
        err.code = e.code;
        err.retryAfter = e.retryAfter;
        err.rpcCode = out.errorCode;
        return fail(op, err);
      }
      if (out.kind == mt::RpcOutcome::Kind::Failed) {
        if (out.code == ErrorCode::ResourceLimit && (limit = smallerLimit(limit)) > 0) continue;
        if (out.code == ErrorCode::SessionRevoked) dropSession(InvalidReason::SessionRevoked, true);
        return fail(op, out.code);
      }
      arena.reset();
      tl::Decoder dec(arena, {cfg_.maxTlDepth, cfg_.maxTlObjects});
      tl::Reader r(out.body.view());
      resp = dec.decodeObject(r);
      if (resp) break;
      if (dec.error() == ErrorCode::ResourceLimit && (limit = smallerLimit(limit)) > 0) continue;
      logDecodeError(dec);
      return fail(op, dec.error());
    }

    const tl::Vector *dialogs = nullptr, *messages = nullptr, *chats = nullptr, *users = nullptr;
    if (resp->id == tl::id::messages_dialogs) {
      namespace f = tl::f::messages_dialogs;
      dialogs = (*resp)[f::dialogs].vec();
      messages = (*resp)[f::messages].vec();
      chats = (*resp)[f::chats].vec();
      users = (*resp)[f::users].vec();
      end = true;
    } else if (resp->id == tl::id::messages_dialogsSlice) {
      namespace f = tl::f::messages_dialogsSlice;
      dialogs = (*resp)[f::dialogs].vec();
      messages = (*resp)[f::messages].vec();
      chats = (*resp)[f::chats].vec();
      users = (*resp)[f::users].vec();
    } else if (resp->id == tl::id::messages_dialogsNotModified) {
      end = true;
    } else {
      return fail(op, ErrorCode::ProtocolViolation);
    }
    cache_.absorbUsers(users);
    cache_.absorbChats(chats);
    if (!dialogs || dialogs->size() == 0) {
      end = true;
      break;
    }

    auto findMsg = [&](PeerKey peer, int32_t id) -> const tl::Object* {
      for (uint32_t i = 0; messages && i < messages->size(); ++i) {
        const tl::Object* m = (*messages)[i].obj();
        if (read::messageId(m) == id && read::messagePeer(m) == peer) return m;
      }
      return nullptr;
    };

    bool haveNext = false;
    int32_t nDate = 0, nId = 0;
    PeerKey nPeer;
    for (uint32_t i = 0; i < dialogs->size(); ++i) {
      const tl::Object* d = (*dialogs)[i].obj();
      if (!d || d->id != tl::id::dialog) continue;  // dialogFolder rows are not chats
      namespace f = tl::f::dialog;
      PeerKey peer = read::peerFromTl((*d)[f::peer].obj());
      if (!peer.id) continue;
      int32_t top = (*d)[f::top_message].asInt();
      const tl::Object* m = findMsg(peer, top);
      PeerKey from = read::messageFrom(m);
      if (from.id) cache_.noteContext(from, peer, top);
      int32_t date = read::messageDate(m);
      api::InputPeer probe;
      if (cache_.inputPeer(peer, selfId_, probe) && m) {
        haveNext = true;
        nDate = date;
        nId = top;
        nPeer = peer;
      }
      bool isPinned = (*d)[f::pinned].asBool();
      if (!cur && isPinned && pinned->size() < 100 && !contains(pinned.get(), peer)) pinned->push_back(peer);
      if (cur && contains(pinned.get(), peer)) continue;  // pinned rows are shown once
      if (contains(seam, peer) || contains(&seen, peer)) continue;
      seen.push_back(peer);

      Row row;
      row.d.peer = peer;
      row.d.pinned = isPinned;
      row.d.unreadCount = (*d)[f::unread_count].asInt();
      row.d.date = date;
      const read::PeerEntry* e = cache_.find(peer);
      if (e) {
        row.d.kind = e->kind;
        row.title = e->deleted && e->name.empty() ? cfg_.strings.deletedAccount : e->name;
      } else {
        row.d.kind = peer.type == PeerType::Chat ? ChatKind::Group : ChatKind::Private;
      }
      row.preview = read::previewOf(m, cfg_.strings, row.d.previewHidden);
      rows.push_back(std::move(row));
    }
    if (!end) {
      if (!haveNext) return fail(op, ErrorCode::PeerUnavailable);
      if (cur && nDate == offDate && nId == offId && nPeer == offPeer) return fail(op, ErrorCode::ProtocolViolation);
      offDate = nDate;
      offId = nId;
      offPeer = nPeer;
    }
  }

  page->count = rows.size();
  page->dialogs = page->array<Dialog>(rows.size());
  if (rows.size() && !page->dialogs) return fail(op, ErrorCode::ResourceLimit);
  for (size_t i = 0; i < rows.size(); ++i) {
    page->dialogs[i] = rows[i].d;
    page->dialogs[i].title = page->str(rows[i].title);
    page->dialogs[i].preview = page->str(rows[i].preview);
  }
  page->end = end;
  if (!end) {
    auto st = std::make_shared<Cursor::State>();
    st->kind = PageKind::Dialogs;
    st->generation = gen;
    st->folder = op.folder;
    st->offsetDate = offDate;
    st->offsetId = offId;
    st->offsetPeer = offPeer;
    st->pinned = pinned;
    st->lastPage = std::make_shared<std::vector<PeerKey>>(seen);
    page->next.state_ = st;
  }
  page->attach();
  Event ev;
  ev.type = EventType::PageReady;
  ev.page = Page(std::move(page));
  finish(op, std::move(ev));
}

void ClientImpl::runHistory(OpState& op) {
  const Cursor::State* cur = op.cursor.state_.get();
  uint32_t gen = historyGeneration_.load();
  if (cur && cur->generation != gen) return fail(op, ErrorCode::StaleHandle);
  api::InputPeer ip;
  if (!cache_.inputPeer(op.peer, selfId_, ip)) return fail(op, ErrorCode::PeerUnavailable);
  Deadline dl = opDeadline(op, cfg_.opDeadlineMs);
  int32_t offsetId = cur ? cur->historyOffsetId : 0;
  int32_t limit = op.limit;
  int attempts = 0;

  Arena arena(16 * 1024);
  mt::RpcOutcome out;
  const tl::Object* resp = nullptr;
  for (;;) {
    if (++attempts > 9) return fail(op, ErrorCode::ResourceLimit);
    out = net_.call(ByteView(api::getHistory(ip, offsetId, limit)), dl);
    if (out.kind == mt::RpcOutcome::Kind::RpcError) {
      auto e = client::mapRpcError(out.errorCode, out.errorMessage);
      if (e.code == ErrorCode::SessionRevoked) dropSession(InvalidReason::SessionRevoked, true);
      Error err;
      err.code = e.code;
      err.retryAfter = e.retryAfter;
      err.rpcCode = out.errorCode;
      return fail(op, err);
    }
    if (out.kind == mt::RpcOutcome::Kind::Failed) {
      if (out.code == ErrorCode::ResourceLimit && (limit = smallerLimit(limit)) > 0) continue;
      if (out.code == ErrorCode::SessionRevoked) dropSession(InvalidReason::SessionRevoked, true);
      return fail(op, out.code);
    }
    arena.reset();
    tl::Decoder dec(arena, {cfg_.maxTlDepth, cfg_.maxTlObjects});
    tl::Reader r(out.body.view());
    resp = dec.decodeObject(r);
    if (resp) break;
    if (dec.error() == ErrorCode::ResourceLimit && (limit = smallerLimit(limit)) > 0) continue;
    logDecodeError(dec);
    return fail(op, dec.error());
  }

  const tl::Vector *messages = nullptr, *chats = nullptr, *users = nullptr;
  bool end = false;
  switch (resp->id) {
    case tl::id::messages_messages:
      messages = (*resp)[tl::f::messages_messages::messages].vec();
      chats = (*resp)[tl::f::messages_messages::chats].vec();
      users = (*resp)[tl::f::messages_messages::users].vec();
      end = true;
      break;
    case tl::id::messages_messagesSlice:
      messages = (*resp)[tl::f::messages_messagesSlice::messages].vec();
      chats = (*resp)[tl::f::messages_messagesSlice::chats].vec();
      users = (*resp)[tl::f::messages_messagesSlice::users].vec();
      break;
    case tl::id::messages_channelMessages:
      messages = (*resp)[tl::f::messages_channelMessages::messages].vec();
      chats = (*resp)[tl::f::messages_channelMessages::chats].vec();
      users = (*resp)[tl::f::messages_channelMessages::users].vec();
      break;
    case tl::id::messages_messagesNotModified:
      end = true;
      break;
    default:
      return fail(op, ErrorCode::ProtocolViolation);
  }
  cache_.absorbUsers(users);
  cache_.absorbChats(chats);

  auto page = std::make_unique<PageImpl>(PageKind::History, pages_);
  uint32_t n = messages ? messages->size() : 0;
  if (n == 0) end = true;
  int32_t minId = 0;
  for (uint32_t i = 0; i < n; ++i) {
    const tl::Object* m = (*messages)[i].obj();
    int32_t id = read::messageId(m);
    if (id > 0 && (minId == 0 || id < minId)) minId = id;
    PeerKey from = read::messageFrom(m);
    if (from.id) cache_.noteContext(from, op.peer, id);
  }
  if (!end && offsetId != 0 && (minId == 0 || minId >= offsetId)) return fail(op, ErrorCode::ProtocolViolation);

  page->messages = page->array<Message>(n);
  if (n && !page->messages) return fail(op, ErrorCode::ResourceLimit);
  read::MsgCtx ctx{*page, cache_, cfg_.strings, selfId_, net_.clock().unixSec()};
  size_t k = 0;
  for (uint32_t i = 0; i < n; ++i) {
    if (read::buildMessage(ctx, (*messages)[i].obj(), page->messages[k])) ++k;
  }
  std::sort(page->messages, page->messages + k, [](const Message& a, const Message& b) { return a.id > b.id; });
  page->count = k;
  page->end = end;
  if (!end) {
    auto st = std::make_shared<Cursor::State>();
    st->kind = PageKind::History;
    st->generation = gen;
    st->peer = op.peer;
    st->historyOffsetId = minId;
    page->next.state_ = st;
  }
  page->attach();
  Event ev;
  ev.type = EventType::PageReady;
  ev.page = Page(std::move(page));
  finish(op, std::move(ev));
}

}  // namespace tgr
