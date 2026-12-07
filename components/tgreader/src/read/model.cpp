#include "read/model.h"

#include <cstdint>

#include <algorithm>

#include "read/text.h"

namespace tgr::read {

namespace fm = tl::f::message;
namespace fs = tl::f::messageService;

int32_t messageId(const tl::Object* m) {
  if (!m) return 0;
  if (m->id == tl::id::message) return (*m)[fm::id].asInt();
  if (m->id == tl::id::messageService) return (*m)[fs::id].asInt();
  if (m->id == tl::id::messageEmpty) return (*m)[tl::f::messageEmpty::id].asInt();
  return 0;
}

int32_t messageDate(const tl::Object* m) {
  if (!m) return 0;
  if (m->id == tl::id::message) return (*m)[fm::date].asInt();
  if (m->id == tl::id::messageService) return (*m)[fs::date].asInt();
  return 0;
}

PeerKey messagePeer(const tl::Object* m) {
  if (!m) return {};
  if (m->id == tl::id::message) return peerFromTl((*m)[fm::peer_id].obj());
  if (m->id == tl::id::messageService) return peerFromTl((*m)[fs::peer_id].obj());
  if (m->id == tl::id::messageEmpty) return peerFromTl((*m)[tl::f::messageEmpty::peer_id].obj());
  return {};
}

PeerKey messageFrom(const tl::Object* m) {
  if (!m) return {};
  if (m->id == tl::id::message) return peerFromTl((*m)[fm::from_id].obj());
  if (m->id == tl::id::messageService) return peerFromTl((*m)[fs::from_id].obj());
  return {};
}

// ------------------------------------------------------------------ entities

static bool mapEntity(uint32_t id, EntityType& t) {
  switch (id) {
    case tl::id::messageEntityBold: t = EntityType::Bold; return true;
    case tl::id::messageEntityItalic: t = EntityType::Italic; return true;
    case tl::id::messageEntityUnderline: t = EntityType::Underline; return true;
    case tl::id::messageEntityStrike: t = EntityType::Strike; return true;
    case tl::id::messageEntityCode: t = EntityType::Code; return true;
    case tl::id::messageEntityPre: t = EntityType::Pre; return true;
    case tl::id::messageEntityUrl: t = EntityType::Url; return true;
    case tl::id::messageEntityTextUrl: t = EntityType::TextUrl; return true;
    case tl::id::messageEntityMention: t = EntityType::Mention; return true;
    case tl::id::messageEntityMentionName: t = EntityType::MentionName; return true;
    case tl::id::messageEntityHashtag: t = EntityType::Hashtag; return true;
    case tl::id::messageEntityBotCommand: t = EntityType::BotCommand; return true;
    case tl::id::messageEntityEmail: t = EntityType::Email; return true;
    case tl::id::messageEntityPhone: t = EntityType::Phone; return true;
    case tl::id::messageEntityBlockquote: t = EntityType::Blockquote; return true;
    case tl::id::messageEntitySpoiler: t = EntityType::Spoiler; return true;
    case tl::id::messageEntityCustomEmoji: t = EntityType::CustomEmoji; return true;
    default: return false;
  }
}

void convertEntities(PageImpl& page, std::string_view text, const tl::Vector* ents, Message& out) {
  out.entities = nullptr;
  out.entityCount = 0;
  if (!ents || ents->size() == 0) return;
  size_t n = ents->size();
  Entity* arr = page.array<Entity>(std::min(n, kMaxEntities));
  size_t k = 0;
  for (size_t i = 0; i < n; ++i) {
    const tl::Object* e = (*ents)[uint32_t(i)].obj();
    if (!e) continue;
    bool spoiler = e->id == tl::id::messageEntitySpoiler;
    EntityType t;
    if (!mapEntity(e->id, t)) continue;  // unknown types: dropped, text kept
    if (k >= kMaxEntities || !arr) {
      if (spoiler) out.textHidden = true;  // a dropped spoiler hides the whole text
      continue;
    }
    // Every entity layout starts with (flags?) offset:int length:int.
    const tl::CtorDesc& cd = tl::kCtors[e->ctor];
    uint16_t base = 0;
    if (cd.paramCount > 0 && tl::kDescs[tl::kParams[cd.paramStart].desc].kind == tl::DescKind::Flags) base = 1;
    int64_t off = (*e)[base].asInt(-1);
    int64_t len = (*e)[uint16_t(base + 1)].asInt(-1);
    uint32_t bo, bl;
    if (!utf16RangeToBytes(text, off, len, bo, bl)) {
      if (spoiler) out.textHidden = true;
      continue;  // damaged entity dropped
    }
    Entity& dst = arr[k++];
    dst.type = t;
    dst.offset = bo;
    dst.length = bl;
    if (e->id == tl::id::messageEntityTextUrl) dst.extra = page.str((*e)[tl::f::messageEntityTextUrl::url].str());
    if (e->id == tl::id::messageEntityPre) dst.extra = page.str((*e)[tl::f::messageEntityPre::language].str());
    if (e->id == tl::id::messageEntityMentionName) dst.userId = (*e)[tl::f::messageEntityMentionName::user_id].asLong();
  }
  out.entities = arr;
  out.entityCount = uint16_t(k);
}

// ------------------------------------------------------------------ media

std::string_view mediaLabel(MediaType t, const Strings& s) {
  switch (t) {
    case MediaType::Photo: return s.photo;
    case MediaType::Video: return s.video;
    case MediaType::Audio: return s.audio;
    case MediaType::Voice: return s.voice;
    case MediaType::VideoNote: return s.videoNote;
    case MediaType::Document: return s.document;
    case MediaType::Sticker: return s.sticker;
    case MediaType::Animation: return s.animation;
    case MediaType::Poll: return s.poll;
    case MediaType::WebPage: return s.webPage;
    case MediaType::Contact: return s.contact;
    case MediaType::Geo: return s.geo;
    case MediaType::Expiring: return s.expiringMedia;
    case MediaType::Other: return s.otherMedia;
    case MediaType::None: return {};
  }
  return {};
}

MediaType mediaType(const tl::Object* media, const Strings& s, std::string& title, std::string& url) {
  (void)s;
  if (!media || media->id == tl::id::messageMediaEmpty) return MediaType::None;
  switch (media->id) {
    case tl::id::messageMediaPhoto:
      if ((*media)[tl::f::messageMediaPhoto::ttl_seconds].present()) return MediaType::Expiring;
      return MediaType::Photo;
    case tl::id::messageMediaDocument: {
      namespace f = tl::f::messageMediaDocument;
      if ((*media)[f::ttl_seconds].present()) return MediaType::Expiring;
      MediaType t = MediaType::Document;
      if ((*media)[f::round].asBool()) t = MediaType::VideoNote;
      else if ((*media)[f::voice].asBool()) t = MediaType::Voice;
      else if ((*media)[f::video].asBool()) t = MediaType::Video;
      const tl::Object* doc = (*media)[f::document].obj();
      if (doc && doc->id == tl::id::document) {
        const tl::Vector* attrs = (*doc)[tl::f::document::attributes].vec();
        bool animated = false, sticker = false, video = false, round = false, audio = false, voice = false;
        for (uint32_t i = 0; attrs && i < attrs->size(); ++i) {
          const tl::Object* a = (*attrs)[i].obj();
          if (!a) continue;
          if (a->id == tl::id::documentAttributeFilename) title = std::string((*a)[tl::f::documentAttributeFilename::file_name].str());
          else if (a->id == tl::id::documentAttributeAnimated) animated = true;
          else if (a->id == tl::id::documentAttributeSticker) sticker = true;
          else if (a->id == tl::id::documentAttributeVideo) {
            video = true;
            round = (*a)[tl::f::documentAttributeVideo::round_message].asBool();
          } else if (a->id == tl::id::documentAttributeAudio) {
            audio = true;
            voice = (*a)[tl::f::documentAttributeAudio::voice].asBool();
            if (title.empty()) {
              std::string perf((*a)[tl::f::documentAttributeAudio::performer].str());
              std::string tt((*a)[tl::f::documentAttributeAudio::title].str());
              if (!perf.empty() && !tt.empty()) title = perf + " - " + tt;
              else title = perf + tt;
            }
          }
        }
        if (t == MediaType::Document) {
          if (sticker) t = MediaType::Sticker;
          else if (animated) t = MediaType::Animation;
          else if (round) t = MediaType::VideoNote;
          else if (video) t = MediaType::Video;
          else if (voice) t = MediaType::Voice;
          else if (audio) t = MediaType::Audio;
        }
      }
      return t;
    }
    case tl::id::messageMediaPoll: {
      const tl::Object* poll = (*media)[tl::f::messageMediaPoll::poll].obj();
      if (poll && poll->id == tl::id::poll) {
        const tl::Object* q = (*poll)[tl::f::poll::question].obj();
        if (q && q->id == tl::id::textWithEntities) title = std::string((*q)[tl::f::textWithEntities::text].str());
      }
      return MediaType::Poll;
    }
    case tl::id::messageMediaWebPage: {
      const tl::Object* wp = (*media)[tl::f::messageMediaWebPage::webpage].obj();
      if (wp && wp->id == tl::id::webPage) {
        title = std::string((*wp)[tl::f::webPage::title].str());
        if (title.empty()) title = std::string((*wp)[tl::f::webPage::site_name].str());
        url = std::string((*wp)[tl::f::webPage::url].str());
      } else if (wp && wp->id == tl::id::webPageEmpty) {
        url = std::string((*wp)[tl::f::webPageEmpty::url].str());
      } else if (wp && wp->id == tl::id::webPagePending) {
        url = std::string((*wp)[tl::f::webPagePending::url].str());
      }
      return MediaType::WebPage;
    }
    case tl::id::messageMediaContact: {
      namespace f = tl::f::messageMediaContact;
      std::string first((*media)[f::first_name].str()), last((*media)[f::last_name].str());
      title = first;
      if (!last.empty()) title += (title.empty() ? "" : " ") + last;
      return MediaType::Contact;
    }
    case tl::id::messageMediaGeo:
    case tl::id::messageMediaGeoLive:
      return MediaType::Geo;
    case tl::id::messageMediaVenue:
      title = std::string((*media)[tl::f::messageMediaVenue::title].str());
      return MediaType::Geo;
    default:
      return MediaType::Other;
  }
}

std::string serviceText(const tl::Object* a, const Strings& s) {
  if (!a) return s.serviceMessage;
  auto withTitle = [](const std::string& label, std::string_view title) {
    return title.empty() ? label : label + ": " + std::string(title);
  };
  switch (a->id) {
    case tl::id::messageActionChatCreate: return withTitle(s.chatCreated, (*a)[tl::f::messageActionChatCreate::title].str());
    case tl::id::messageActionChatEditTitle: return withTitle(s.titleChanged, (*a)[tl::f::messageActionChatEditTitle::title].str());
    case tl::id::messageActionChatEditPhoto: return s.photoChanged;
    case tl::id::messageActionChatDeletePhoto: return s.photoRemoved;
    case tl::id::messageActionChatAddUser: return s.membersAdded;
    case tl::id::messageActionChatDeleteUser: return s.memberLeft;
    case tl::id::messageActionChatJoinedByLink:
    case tl::id::messageActionChatJoinedByRequest: return s.joinedByLink;
    case tl::id::messageActionChannelCreate: return withTitle(s.channelCreated, (*a)[tl::f::messageActionChannelCreate::title].str());
    case tl::id::messageActionChatMigrateTo:
    case tl::id::messageActionChannelMigrateFrom: return s.migrated;
    case tl::id::messageActionPinMessage: return s.pinned;
    case tl::id::messageActionHistoryClear: return s.historyCleared;
    case tl::id::messageActionPhoneCall: return s.call;
    case tl::id::messageActionScreenshotTaken: return s.screenshot;
    case tl::id::messageActionCustomAction: {
      std::string_view m = (*a)[tl::f::messageActionCustomAction::message].str();
      return m.empty() ? s.serviceMessage : std::string(m);
    }
    case tl::id::messageActionContactSignUp: return s.joinedTelegram;
    case tl::id::messageActionSetMessagesTTL: return s.ttlChanged;
    case tl::id::messageActionGroupCall:
    case tl::id::messageActionGroupCallScheduled:
    case tl::id::messageActionInviteToGroupCall: return s.groupCall;
    case tl::id::messageActionTopicCreate: return withTitle(s.topicCreated, (*a)[tl::f::messageActionTopicCreate::title].str());
    default: return s.serviceMessage;
  }
}

// Replaces spoiler ranges with a mask (preview only).
static std::string maskSpoilers(std::string_view text, const tl::Vector* ents, const Strings& s, bool& hidden) {
  if (!ents) return std::string(text);
  struct R { uint32_t o, l; };
  std::vector<R> spans;
  for (uint32_t i = 0; i < ents->size(); ++i) {
    const tl::Object* e = (*ents)[i].obj();
    if (!e || e->id != tl::id::messageEntitySpoiler) continue;
    uint32_t bo, bl;
    if (!utf16RangeToBytes(text, (*e)[tl::f::messageEntitySpoiler::offset].asInt(-1),
                           (*e)[tl::f::messageEntitySpoiler::length].asInt(-1), bo, bl)) {
      hidden = true;
      return std::string();
    }
    spans.push_back({bo, bl});
  }
  if (spans.empty()) return std::string(text);
  std::sort(spans.begin(), spans.end(), [](const R& a, const R& b) { return a.o < b.o; });
  std::string out;
  uint32_t pos = 0;
  for (const R& r : spans) {
    if (r.o < pos) continue;
    out.append(text.substr(pos, r.o - pos));
    out.append(s.spoilerMask);
    pos = r.o + r.l;
  }
  if (pos < text.size()) out.append(text.substr(pos));
  return out;
}

std::string previewOf(const tl::Object* m, const Strings& s, bool& hidden) {
  hidden = false;
  if (!m) return std::string();
  if (m->id == tl::id::messageService) return serviceText((*m)[fs::action].obj(), s);
  if (m->id != tl::id::message) return std::string();
  std::string title, url;
  MediaType mt = mediaType((*m)[fm::media].obj(), s, title, url);
  if (mt == MediaType::Expiring) {
    hidden = true;
    return s.expiringMedia;
  }
  std::string text = maskSpoilers((*m)[fm::message].str(), (*m)[fm::entities].vec(), s, hidden);
  if (hidden) return s.spoilerMask;
  if (text.empty() && mt != MediaType::None) {
    text = std::string(mediaLabel(mt, s));
    if (!title.empty()) text += ": " + title;
  }
  for (char& c : text)
    if (c == '\n' || c == '\r') c = ' ';
  return std::string(truncateUtf8(text, kPreviewBytes));
}

// ------------------------------------------------------------------ messages

bool buildMessage(MsgCtx& ctx, const tl::Object* m, Message& out) {
  if (!m || (m->id != tl::id::message && m->id != tl::id::messageService)) return false;
  bool service = m->id == tl::id::messageService;
  out = Message();
  PeerKey chat = messagePeer(m);
  PeerKey from = messageFrom(m);
  out.id = messageId(m);
  out.date = messageDate(m);
  out.out = service ? (*m)[fs::out].asBool() : (*m)[fm::out].asBool();
  int32_t ttl = service ? (*m)[fs::ttl_period].asInt() : (*m)[fm::ttl_period].asInt();
  if (ttl > 0) {
    out.ttlPeriod = ttl;
    int64_t exp = int64_t(out.date) + ttl;  // hostile values must not overflow
    out.expiresAt = exp > INT32_MAX ? INT32_MAX : int32_t(exp);
    if (ctx.serverNow > 0 && out.expiresAt <= ctx.serverNow) return false;  // already deleted
  }

  // Sender
  const PeerEntry* chatEntry = ctx.cache.find(chat);
  if (from.id) {
    out.sender.present = true;
    out.sender.type = from.type;
    out.sender.id = from.id;
    const PeerEntry* e = ctx.cache.find(from);
    if (e) out.sender.name = ctx.page.str(e->deleted && e->name.empty() ? ctx.s.deletedAccount : e->name);
  } else if (chat.type == PeerType::User) {
    out.sender.present = true;
    out.sender.type = PeerType::User;
    out.sender.id = out.out ? ctx.selfId : chat.id;
    const PeerEntry* e = ctx.cache.find({PeerType::User, out.sender.id});
    if (e) out.sender.name = ctx.page.str(e->name);
  } else if (chat.type == PeerType::Channel) {
    out.sender.present = true;
    out.sender.type = PeerType::Channel;
    out.sender.id = chat.id;
    if (chatEntry) out.sender.name = ctx.page.str(chatEntry->name);
  }

  const tl::Object* reply = service ? (*m)[fs::reply_to].obj() : (*m)[fm::reply_to].obj();
  if (reply && reply->id == tl::id::messageReplyHeader) {
    namespace fr = tl::f::messageReplyHeader;
    out.hasReply = true;
    out.replyToId = (*reply)[fr::reply_to_msg_id].asInt();
    std::string_view q = (*reply)[fr::quote_text].str();
    std::string t, u;
    if (mediaType((*reply)[fr::reply_media].obj(), ctx.s, t, u) == MediaType::Expiring) {
      out.replyQuote = ctx.page.str(ctx.s.expiringMedia);
    } else if (!q.empty()) {
      out.replyQuote = ctx.page.str(q);
    }
  }

  if (service) {
    out.service = true;
    out.serviceText = ctx.page.str(serviceText((*m)[fs::action].obj(), ctx.s));
    return true;
  }

  std::string_view text = (*m)[fm::message].str();
  out.text = ctx.page.str(text);
  convertEntities(ctx.page, text, (*m)[fm::entities].vec(), out);
  std::string title, url;
  out.media = mediaType((*m)[fm::media].obj(), ctx.s, title, url);
  if (out.media == MediaType::Expiring) {
    title.clear();
    url.clear();
  }
  out.mediaTitle = ctx.page.str(title);
  out.mediaUrl = ctx.page.str(url);
  out.postAuthor = ctx.page.str((*m)[fm::post_author].str());
  out.editDate = (*m)[fm::edit_date].asInt();
  out.groupedId = (*m)[fm::grouped_id].asLong();

  const tl::Object* fwd = (*m)[fm::fwd_from].obj();
  if (fwd && fwd->id == tl::id::messageFwdHeader) {
    namespace ff = tl::f::messageFwdHeader;
    out.isForward = true;
    PeerKey src = peerFromTl((*fwd)[ff::from_id].obj());
    const PeerEntry* e = src.id ? ctx.cache.find(src) : nullptr;
    std::string_view fromName = (*fwd)[ff::from_name].str();
    if (e && !e->name.empty()) out.forwardFrom = ctx.page.str(e->name);
    else if (!fromName.empty()) out.forwardFrom = ctx.page.str(fromName);
    else {
      out.forwardHidden = true;
      out.forwardFrom = ctx.page.str(ctx.s.hiddenSender);
    }
  }
  return true;
}

}  // namespace tgr::read
