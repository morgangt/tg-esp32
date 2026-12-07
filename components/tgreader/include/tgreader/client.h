// esp32-tgreader: C++ facade (spec 6).
//
// All public calls, including nextEvent(), must be made by one owner task.
// Commands answer synchronously with Accepted(opId) or a refusal code; every
// accepted operation produces exactly one final event. The facade never throws.
#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "tgreader/port.h"
#include "tgreader/types.h"

namespace tgr {

// Owns a UTF-8 secret (cloud password) and wipes it on destruction in a way the
// optimizer cannot remove.
class SecretBuffer {
 public:
  SecretBuffer() = default;
  SecretBuffer(const char* data, size_t len);
  explicit SecretBuffer(const std::string& s) : SecretBuffer(s.data(), s.size()) {}
  ~SecretBuffer();
  SecretBuffer(SecretBuffer&& o) noexcept;
  SecretBuffer& operator=(SecretBuffer&& o) noexcept;
  SecretBuffer(const SecretBuffer&) = delete;
  SecretBuffer& operator=(const SecretBuffer&) = delete;

  void append(const char* data, size_t len);
  void wipe();
  const uint8_t* data() const { return buf_.data(); }
  size_t size() const { return buf_.size(); }

 private:
  std::vector<uint8_t> buf_;
};

struct DcAddress {
  int32_t id = 0;
  std::string ipv4;
  uint16_t port = 443;
};

struct RsaPublicKey {
  std::vector<uint8_t> modulus;   // big-endian
  std::vector<uint8_t> exponent;  // big-endian
};

// Placeholder texts used in pages (spec 5.4). Defaults are Russian; override
// for other UI languages.
struct Strings {
  std::string serviceMessage = "Служебное сообщение";
  std::string hiddenSender = "Скрытый отправитель";
  std::string deletedAccount = "Удалённый аккаунт";
  std::string expiringMedia = "Исчезающее медиа";
  std::string spoilerMask = "░░░";
  std::string photo = "Фото";
  std::string video = "Видео";
  std::string audio = "Аудио";
  std::string voice = "Голосовое сообщение";
  std::string videoNote = "Видеосообщение";
  std::string document = "Файл";
  std::string sticker = "Стикер";
  std::string animation = "GIF";
  std::string poll = "Опрос";
  std::string webPage = "Ссылка";
  std::string contact = "Контакт";
  std::string geo = "Геопозиция";
  std::string otherMedia = "Медиа";
  // service actions
  std::string chatCreated = "Чат создан";
  std::string titleChanged = "Название изменено";
  std::string photoChanged = "Фото чата изменено";
  std::string photoRemoved = "Фото чата удалено";
  std::string membersAdded = "Новые участники";
  std::string memberLeft = "Участник вышел";
  std::string joinedByLink = "Вступление по ссылке";
  std::string channelCreated = "Канал создан";
  std::string migrated = "Группа стала супергруппой";
  std::string pinned = "Сообщение закреплено";
  std::string historyCleared = "История очищена";
  std::string call = "Звонок";
  std::string screenshot = "Снимок экрана";
  std::string joinedTelegram = "Теперь в Telegram";
  std::string ttlChanged = "Изменён таймер автоудаления";
  std::string groupCall = "Групповой звонок";
  std::string topicCreated = "Создана тема";
};

struct Config {
  // Application keys (never committed to a public repository, spec 1).
  int32_t apiId = 0;
  std::string apiHash;

  // initConnection parameters.
  std::string deviceModel = "Xteink X4C";
  std::string systemVersion = "ESP32-S3";
  std::string appVersion = "0.7.0";
  std::string systemLangCode = "en";
  std::string langCode = "en";

  bool testDc = false;  // Telegram test environment

  // Timeouts (spec 3.1, 7.3).
  uint32_t qrTimeoutMs = 120000;
  uint32_t interactionTimeoutMs = 300000;  // password input, account confirmation
  uint32_t srpTimeoutMs = 60000;
  uint32_t opDeadlineMs = 30000;
  uint32_t connectTimeoutMs = 10000;

  // Limits (spec 7.2).
  uint32_t maxFrameBytes = 512 * 1024;
  uint32_t maxInflatedBytes = 1024 * 1024;
  uint32_t maxTlDepth = 16;
  uint32_t maxTlObjects = 8192;

  Strings strings;

  size_t workerStackBytes = 16 * 1024;
  size_t eventQueueCapacity = 16;

  // Overrides for the Linux test bench; leave empty on devices.
  std::vector<DcAddress> bootstrapDcs;
  std::vector<RsaPublicKey> rsaKeys;
  int32_t bootstrapDcId = 2;
};

class TgClient {
 public:
  // Returns nullptr if the configuration is invalid.
  static std::unique_ptr<TgClient> create(const Config& config, Port& port);
  virtual ~TgClient() = default;

  virtual Accepted restoreSession() = 0;
  virtual Accepted beginQrLogin() = 0;
  virtual Accepted submitPassword(OpId op, SecretBuffer&& password) = 0;
  virtual Accepted confirmAccount(OpId op) = 0;
  virtual Accepted retrySave(OpId op) = 0;

  // folder: 0 = main list, 1 = archive. limit 1..50 (default 20).
  virtual Accepted getDialogs(int32_t folder, const Cursor& cursor, int32_t limit = 20) = 0;
  virtual Accepted getHistory(PeerKey peer, const Cursor& cursor, int32_t limit = 20) = 0;

  // Synchronous code: Ok (accepted), TooLate, AlreadyFinished, UnknownOperation.
  virtual ErrorCode cancel(OpId op) = 0;
  virtual Accepted suspend() = 0;
  virtual Accepted logOut() = 0;
  virtual Accepted forgetLocal() = 0;

  // Non-blocking. Returns false when the queue is empty.
  virtual bool nextEvent(Event& out) = 0;
};

}  // namespace tgr
