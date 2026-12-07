// Conversion of TL dialogs/messages into page rows (spec 5.1, 5.3-5.5).
#pragma once

#include <string>
#include <vector>

#include "client/internal.h"
#include "read/peer_cache.h"
#include "tl/decoder.h"

namespace tgr::read {

constexpr size_t kMaxEntities = 256;
constexpr size_t kPreviewBytes = 160;

struct MsgCtx {
  PageImpl& page;
  const PeerCache& cache;
  const Strings& s;
  int64_t selfId;
  int32_t serverNow;
};

// Converts message/messageService. Returns false for messageEmpty and for
// auto-deleting messages whose time has passed (still counted for paging).
bool buildMessage(MsgCtx& ctx, const tl::Object* m, Message& out);

// Converts entities into UTF-8 byte ranges stored in the page arena.
// Damaged/dropped spoilers set textHidden.
void convertEntities(PageImpl& page, std::string_view text, const tl::Vector* entities, Message& out);

MediaType mediaType(const tl::Object* media, const Strings& s, std::string& title, std::string& url);
std::string_view mediaLabel(MediaType t, const Strings& s);
std::string serviceText(const tl::Object* action, const Strings& s);

// Preview of the last message for the dialog list (expiring media and
// spoilers are masked).
std::string previewOf(const tl::Object* m, const Strings& s, bool& hidden);

int32_t messageId(const tl::Object* m);
int32_t messageDate(const tl::Object* m);
PeerKey messagePeer(const tl::Object* m);
PeerKey messageFrom(const tl::Object* m);

}  // namespace tgr::read
