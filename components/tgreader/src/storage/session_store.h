// Encrypted, authenticated session record on the SD card (spec 4).
//
// Two slots (session.a / session.b) with a generation counter give atomic
// updates on FAT without rename. The record key is derived from a 32 byte
// device key kept in NVS; destroying that key makes every copy of the card
// undecryptable.
#pragma once

#include <cstdint>

#include "core/bytes.h"
#include "tgreader/port.h"
#include "tgreader/types.h"

namespace tgr::storage {

enum class AuthState : uint8_t { Unconfirmed = 1, Active = 2, LogoutPending = 3 };

struct Record {
  bool testDc = false;
  int32_t dcId = 0;
  uint8_t authKey[256] = {0};
  uint64_t authKeyId = 0;
  int64_t selfId = 0;
  AuthState state = AuthState::Unconfirmed;
  bool finish = false;          // "complete": log out and wipe at next connection
  uint64_t saltHint = 0;
  int64_t timeHint = 0;         // last known server unix time
  int64_t loginFloodUntil = 0;  // server unix time, stored only if >= 60 s

  void wipe();
};

struct LoadResult {
  ErrorCode code = ErrorCode::Ok;  // Ok, NoSession, StorageUnavailable, StorageForeign,
                                   // StorageCorrupt, StorageVersionUnsupported
  StorageReason reason = StorageReason::None;
};

class SessionStore {
 public:
  static constexpr uint16_t kVersion = 1;
  static constexpr size_t kHeaderSize = 4 + 2 + 2 + 8 + 16 + 12 + 8 + 4;  // 56
  static constexpr size_t kMaxFile = 4096;

  explicit SessionStore(Port& port) : port_(&port) {}

  // Checks that a login can be persisted: card mounted and writable, device key
  // present or creatable (spec 3.1, "Начало").
  ErrorCode checkWritable(StorageReason* reason);

  LoadResult load(Record& out);
  // Saves into the slot with the lower generation. With newDeviceKey a fresh
  // device key is generated first (every new login, spec 4.2).
  ErrorCode save(const Record& r, bool newDeviceKey, StorageReason* reason = nullptr);
  // Wipe order of spec 4.4. Returns Ok once the device key is gone; files are
  // removed now if the card is available, otherwise at the next load().
  ErrorCode erase();
  bool hasDeviceKey();

 private:
  ErrorCode storageError(StorageReason* reason);
  bool deriveKey(const uint8_t devkey[32], ByteView salt, uint8_t out[32]);
  void kcv(const uint8_t devkey[32], ByteView salt, uint8_t out[8]);
  bool loadDeviceKey(uint8_t out[32]);
  void finishPendingWipe();

  Port* port_;
  uint64_t lastGeneration_ = 0;
  int lastSlot_ = -1;
};

Bytes serializeRecord(const Record& r);
bool parseRecord(ByteView b, Record& r);

}  // namespace tgr::storage
