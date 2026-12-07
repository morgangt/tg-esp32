#include "api/requests.h"

namespace tgr::api {

static void writePeerBasic(tl::Writer& w, InputPeer::Kind k, int64_t id, int64_t hash) {
  switch (k) {
    case InputPeer::Kind::Self: w.u32(tl::id::inputPeerSelf); break;
    case InputPeer::Kind::Chat: w.u32(tl::id::inputPeerChat); w.i64(id); break;
    case InputPeer::Kind::User: w.u32(tl::id::inputPeerUser); w.i64(id); w.i64(hash); break;
    case InputPeer::Kind::Channel: w.u32(tl::id::inputPeerChannel); w.i64(id); w.i64(hash); break;
    default: w.u32(tl::id::inputPeerEmpty); break;
  }
}

void writeInputPeer(tl::Writer& w, const InputPeer& p) {
  switch (p.kind) {
    case InputPeer::Kind::UserFromMessage:
      w.u32(tl::id::inputPeerUserFromMessage);
      writePeerBasic(w, p.ctxKind, p.ctxId, p.ctxHash);
      w.i32(p.msgId);
      w.i64(p.id);
      break;
    case InputPeer::Kind::ChannelFromMessage:
      w.u32(tl::id::inputPeerChannelFromMessage);
      writePeerBasic(w, p.ctxKind, p.ctxId, p.ctxHash);
      w.i32(p.msgId);
      w.i64(p.id);
      break;
    default:
      writePeerBasic(w, p.kind, p.id, p.accessHash);
  }
}

Bytes wrapInit(const InitParams& p, ByteView query) {
  tl::Writer w;
  w.u32(tl::fn::invokeWithLayer);
  w.i32(tl::kLayer);
  w.u32(tl::fn::initConnection);
  w.u32(0);  // flags: no proxy, no params
  w.i32(p.apiId);
  w.string(p.deviceModel);
  w.string(p.systemVersion);
  w.string(p.appVersion);
  w.string(p.systemLangCode);
  w.string("");  // lang_pack
  w.string(p.langCode);
  w.raw(query);
  return w.take();
}

Bytes wrapWithoutUpdates(ByteView query) {
  tl::Writer w;
  w.u32(tl::fn::invokeWithoutUpdates);
  w.raw(query);
  return w.take();
}

Bytes helpGetConfig() {
  tl::Writer w;
  w.u32(tl::fn::help_getConfig);
  return w.take();
}

Bytes exportLoginToken(int32_t apiId, const std::string& apiHash) {
  tl::Writer w;
  w.u32(tl::fn::auth_exportLoginToken);
  w.i32(apiId);
  w.string(apiHash);
  w.vectorHeader(0);  // except_ids
  return w.take();
}

Bytes importLoginToken(ByteView token) {
  tl::Writer w;
  w.u32(tl::fn::auth_importLoginToken);
  w.bytes(token);
  return w.take();
}

Bytes accountGetPassword() {
  tl::Writer w;
  w.u32(tl::fn::account_getPassword);
  return w.take();
}

Bytes checkPassword(int64_t srpId, ByteView a, ByteView m1) {
  tl::Writer w;
  w.u32(tl::fn::auth_checkPassword);
  w.u32(tl::id::inputCheckPasswordSRP);
  w.i64(srpId);
  w.bytes(a);
  w.bytes(m1);
  return w.take();
}

Bytes logOut() {
  tl::Writer w;
  w.u32(tl::fn::auth_logOut);
  return w.take();
}

Bytes getUsersSelf() {
  tl::Writer w;
  w.u32(tl::fn::users_getUsers);
  w.vectorHeader(1);
  w.u32(tl::id::inputUserSelf);
  return w.take();
}

Bytes getDialogs(int32_t folder, int32_t offsetDate, int32_t offsetId, const InputPeer& offsetPeer,
                 int32_t limit) {
  tl::Writer w;
  w.u32(tl::fn::messages_getDialogs);
  w.u32(1u << 1);  // folder_id present; pinned dialogs included
  w.i32(folder);
  w.i32(offsetDate);
  w.i32(offsetId);
  writeInputPeer(w, offsetPeer);
  w.i32(limit);
  w.i64(0);  // hash
  return w.take();
}

Bytes getHistory(const InputPeer& peer, int32_t offsetId, int32_t limit) {
  tl::Writer w;
  w.u32(tl::fn::messages_getHistory);
  writeInputPeer(w, peer);
  w.i32(offsetId);
  w.i32(0);  // offset_date
  w.i32(0);  // add_offset
  w.i32(limit);
  w.i32(0);  // max_id
  w.i32(0);  // min_id
  w.i64(0);  // hash
  return w.take();
}

}  // namespace tgr::api
