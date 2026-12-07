// esp32-tgreader: public value types (spec v0.7, sections 5, 6).
#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace tgr {

// Error codes of the facade (spec 6.5).
enum class ErrorCode : uint8_t {
  Ok = 0,
  Busy,
  InvalidArgument,
  InvalidState,
  StaleHandle,
  UnknownOperation,
  TooLate,
  AlreadyFinished,
  NetworkUnavailable,
  DeadlineExceeded,
  FloodWait,
  NoSession,
  SessionRevoked,
  AccountMismatch,
  StorageUnavailable,
  StorageForeign,
  StorageCorrupt,
  StorageVersionUnsupported,
  EntropyUnavailable,
  ResourceLimit,
  PeerUnavailable,
  AccessDenied,
  SchemaUnsupported,
  ProtocolViolation,
  PasswordInvalid,
  Cancelled,
  Internal,
};

const char* errorName(ErrorCode code);

enum class StorageReason : uint8_t { None = 0, NotMounted, ReadOnly, UsbMode, IoError };

struct Error {
  ErrorCode code = ErrorCode::Ok;
  int32_t retryAfter = 0;  // seconds, for FloodWait
  StorageReason storage = StorageReason::None;
  int32_t rpcCode = 0;  // raw Telegram error code if any (never contains secrets)
};

using OpId = uint32_t;

// Synchronous answer of every command: Accepted(opId) or a refusal code.
struct Accepted {
  ErrorCode code = ErrorCode::Ok;
  OpId op = 0;
  bool ok() const { return code == ErrorCode::Ok; }
};

enum class PeerType : uint8_t { User = 0, Chat = 1, Channel = 2 };

struct PeerKey {
  PeerType type = PeerType::User;
  int64_t id = 0;
  bool operator==(const PeerKey& o) const { return type == o.type && id == o.id; }
  bool operator!=(const PeerKey& o) const { return !(*this == o); }
};

enum class ChatKind : uint8_t { Private = 0, Bot, Group, Supergroup, Channel };

// String view into a page arena; valid while the page lives.
struct Str {
  const char* data = nullptr;
  uint32_t size = 0;
  std::string_view view() const { return std::string_view(data ? data : "", size); }
  bool empty() const { return size == 0; }
};

enum class EntityType : uint8_t {
  Bold, Italic, Underline, Strike, Code, Pre, Url, TextUrl, Mention, MentionName,
  Hashtag, BotCommand, Email, Phone, Blockquote, Spoiler, CustomEmoji,
};

// Formatting range in UTF-8 bytes of Message::text.
struct Entity {
  EntityType type = EntityType::Bold;
  uint32_t offset = 0;
  uint32_t length = 0;
  Str extra;            // TextUrl: url, Pre: language, CustomEmoji: empty
  int64_t userId = 0;   // MentionName
};

enum class MediaType : uint8_t {
  None = 0, Photo, Video, Audio, Voice, VideoNote, Document, Sticker, Animation,
  Poll, WebPage, Contact, Geo, Other,
  Expiring,  // ttl_seconds / view-once: neutral placeholder everywhere (spec 5.4)
};

struct Sender {
  bool present = false;
  PeerType type = PeerType::User;
  int64_t id = 0;
  Str name;
};

struct Message {
  int32_t id = 0;
  int32_t date = 0;
  int32_t editDate = 0;
  bool out = false;
  Str text;                       // UTF-8 message text or media caption
  const Entity* entities = nullptr;
  uint16_t entityCount = 0;
  bool textHidden = false;        // spoiler damaged/dropped: whole text must be hidden
  MediaType media = MediaType::None;
  Str mediaTitle;                 // poll question, web page title, file name, contact name
  Str mediaUrl;                   // web page URL
  Sender sender;
  Str postAuthor;
  bool hasReply = false;
  int32_t replyToId = 0;
  Str replyQuote;
  bool isForward = false;
  bool forwardHidden = false;     // "Hidden sender"
  Str forwardFrom;
  int64_t groupedId = 0;
  bool service = false;
  Str serviceText;
  int32_t ttlPeriod = 0;          // auto-delete chats
  int32_t expiresAt = 0;          // date + ttl_period, server time; 0 = never
};

struct Dialog {
  PeerKey peer;
  ChatKind kind = ChatKind::Private;
  Str title;
  Str preview;
  bool previewHidden = false;     // expiring media / damaged spoiler in last message
  int32_t date = 0;
  int32_t unreadCount = 0;
  bool pinned = false;
};

// Opaque continuation cursor; copyable, hidden from UI.
struct Cursor {
  bool valid() const { return state_ != nullptr; }
  struct State;
  std::shared_ptr<const State> state_;
};

enum class PageKind : uint8_t { Dialogs, History };
enum class InvalidReason : uint8_t { Suspended, LoggedOut, Forgotten, SessionRevoked, Destroyed };

class PageImpl;

// A page has a single owner; its strings live as long as the page.
class Page {
 public:
  Page();
  ~Page();
  Page(Page&&) noexcept;
  Page& operator=(Page&&) noexcept;
  Page(const Page&) = delete;
  Page& operator=(const Page&) = delete;

  explicit operator bool() const { return impl_ != nullptr; }
  PageKind kind() const;
  uint32_t handle() const;
  bool valid() const;        // false after PageInvalidated
  bool endOfList() const;
  Cursor next() const;       // continuation; invalid at end of list
  size_t size() const;
  const Dialog& dialog(size_t i) const;
  const Message& message(size_t i) const;
  void release();

  explicit Page(std::unique_ptr<PageImpl> impl);

 private:
  std::unique_ptr<PageImpl> impl_;
};

enum class ServerAuth : uint8_t { None, Terminated, Pending };

enum class EventType : uint8_t {
  None = 0,
  QrChanged,
  PasswordNeeded,
  PasswordChecking,
  AccountConfirmationRequired,
  SavePending,
  Ready,
  Cancelled,
  PageReady,
  PageInvalidated,
  Suspended,
  LoggedOut,
  Forgotten,
  OperationFailed,
};

const char* eventName(EventType t);

struct Event {
  EventType type = EventType::None;
  OpId op = 0;
  // QrChanged
  std::string url;          // tg://login?token=... (secret: do not log)
  int32_t expiresIn = 0;
  // PasswordNeeded
  std::string hint;
  int32_t attempt = 0;
  ErrorCode lastError = ErrorCode::Ok;
  // AccountConfirmationRequired / Ready
  std::string name;
  std::string usernameOrId;
  int64_t selfId = 0;
  // Cancelled
  ServerAuth serverAuth = ServerAuth::None;
  // PageReady
  Page page;
  // PageInvalidated
  uint32_t pageHandle = 0;
  InvalidReason reason = InvalidReason::Suspended;
  // SavePending / OperationFailed
  Error error;
};

}  // namespace tgr
