// Schema-driven generic TL decoder producing a read-only tree in an arena.
// Strings are views into the source buffer, which must outlive the tree.
// Limits (depth, object count, sizes) are checked before memory is allocated
// (spec 7.2).
#pragma once

#include <cstdint>

#include "core/memory.h"
#include "tgreader/types.h"
#include "tl/tl.h"

namespace tgr::tl {

enum class VKind : uint8_t { Absent = 0, Int, Long, Double, Bytes, Bool, Object, Vector };

struct Object;
struct Vector;

struct Value {
  VKind kind = VKind::Absent;
  union {
    int32_t i;
    int64_t l;
    double d;
    bool b;
    struct {
      const uint8_t* p;
      uint32_t n;
    } s;
    const Object* o;
    const Vector* v;
  };
  Value() : l(0) {}

  bool present() const { return kind != VKind::Absent; }
  int32_t asInt(int32_t def = 0) const { return kind == VKind::Int ? i : def; }
  int64_t asLong(int64_t def = 0) const {
    return kind == VKind::Long ? l : kind == VKind::Int ? int64_t(i) : def;
  }
  bool asBool() const { return kind == VKind::Bool && b; }
  ByteView bytes() const { return kind == VKind::Bytes ? ByteView(s.p, s.n) : ByteView(); }
  std::string_view str() const { return bytes().str(); }
  const Object* obj() const { return kind == VKind::Object ? o : nullptr; }
  const Vector* vec() const { return kind == VKind::Vector ? v : nullptr; }
};

struct Object {
  uint32_t id;
  uint16_t ctor;  // index into kCtors
  uint16_t n;
  Value f[1];     // n values (flag fields: Int; `true` flags: Bool)

  const Value& operator[](uint16_t idx) const;
  bool is(uint32_t cid) const { return id == cid; }
};

struct Vector {
  uint32_t n;
  Value items[1];
  const Value& operator[](uint32_t i) const { return items[i]; }
  uint32_t size() const { return n; }
};

struct DecodeLimits {
  uint32_t maxDepth = 16;
  uint32_t maxObjects = 8192;
};

class Decoder {
 public:
  Decoder(Arena& arena, DecodeLimits limits) : arena_(arena), lim_(limits) {}

  // Decodes one boxed object of any kept type. nullptr on error; see error().
  const Object* decodeObject(Reader& r);
  // Decodes a boxed Vector<T> where T is boxed objects.
  const Vector* decodeObjectVector(Reader& r);

  ErrorCode error() const { return err_; }
  uint32_t objects() const { return objects_; }
  uint32_t unknownId() const { return unknownId_; }

 private:
  bool decodeDesc(Reader& r, uint16_t desc, Value& out, uint32_t depth);
  const Object* decodeCtor(Reader& r, uint16_t ctorIdx, uint32_t id, uint32_t depth);
  const Vector* decodeVector(Reader& r, uint16_t elemDesc, uint32_t depth);
  bool fail(ErrorCode c) {
    if (err_ == ErrorCode::Ok) err_ = c;
    return false;
  }

  Arena& arena_;
  DecodeLimits lim_;
  uint32_t objects_ = 0;
  ErrorCode err_ = ErrorCode::Ok;
  uint32_t unknownId_ = 0;
};

// Index of constructor in kCtors, or -1.
int findCtor(uint32_t id);

const Value& absentValue();

}  // namespace tgr::tl
