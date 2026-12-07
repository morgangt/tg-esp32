#include "tl/decoder.h"

#include <new>

namespace tgr::tl {

const Value& absentValue() {
  static const Value v;
  return v;
}

const Value& Object::operator[](uint16_t idx) const { return idx < n ? f[idx] : absentValue(); }

int findCtor(uint32_t id) {
  int lo = 0, hi = int(kCtorCount) - 1;
  while (lo <= hi) {
    int mid = (lo + hi) / 2;
    uint32_t m = kCtors[mid].id;
    if (m == id) return mid;
    if (m < id) lo = mid + 1;
    else hi = mid - 1;
  }
  return -1;
}

const Object* Decoder::decodeObject(Reader& r) {
  uint32_t id = r.u32();
  if (!r.ok()) {
    fail(ErrorCode::ProtocolViolation);
    return nullptr;
  }
  int idx = findCtor(id);
  if (idx < 0) {
    unknownId_ = id;
    fail(ErrorCode::SchemaUnsupported);
    return nullptr;
  }
  return decodeCtor(r, uint16_t(idx), id, 1);
}

const Vector* Decoder::decodeObjectVector(Reader& r) {
  if (r.u32() != kVector) {
    fail(ErrorCode::ProtocolViolation);
    return nullptr;
  }
  uint32_t n = r.u32();
  if (!r.ok() || uint64_t(n) * 4 > r.remaining()) {
    fail(ErrorCode::ProtocolViolation);
    return nullptr;
  }
  size_t sz = sizeof(Vector) + (n ? n - 1 : 0) * sizeof(Value);
  auto* v = static_cast<Vector*>(arena_.alloc(sz));
  if (!v) {
    fail(ErrorCode::ResourceLimit);
    return nullptr;
  }
  v->n = n;
  for (uint32_t i = 0; i < n; ++i) {
    new (&v->items[i]) Value();
    const Object* o = decodeObject(r);
    if (!o) return nullptr;
    v->items[i].kind = VKind::Object;
    v->items[i].o = o;
  }
  return v;
}

const Object* Decoder::decodeCtor(Reader& r, uint16_t ctorIdx, uint32_t id, uint32_t depth) {
  if (depth > lim_.maxDepth) {
    fail(ErrorCode::ResourceLimit);
    return nullptr;
  }
  if (++objects_ > lim_.maxObjects) {
    fail(ErrorCode::ResourceLimit);
    return nullptr;
  }
  const CtorDesc& c = kCtors[ctorIdx];
  size_t sz = sizeof(Object) + (c.paramCount ? c.paramCount - 1 : 0) * sizeof(Value);
  auto* o = static_cast<Object*>(arena_.alloc(sz));
  if (!o) {
    fail(ErrorCode::ResourceLimit);
    return nullptr;
  }
  o->id = id;
  o->ctor = ctorIdx;
  o->n = c.paramCount;
  for (uint16_t i = 0; i < c.paramCount; ++i) new (&o->f[i]) Value();
  for (uint16_t i = 0; i < c.paramCount; ++i) {
    const ParamDesc& p = kParams[c.paramStart + i];
    if (p.flagField != 255) {
      if (p.flagField >= i) return fail(ErrorCode::ProtocolViolation), nullptr;
      uint32_t flags = static_cast<uint32_t>(o->f[p.flagField].i);
      bool set = (flags >> p.flagBit) & 1u;
      if (kDescs[p.desc].kind == DescKind::True) {
        o->f[i].kind = VKind::Bool;
        o->f[i].b = set;
        continue;
      }
      if (!set) continue;  // Absent
    }
    if (!decodeDesc(r, p.desc, o->f[i], depth)) return nullptr;
  }
  return o;
}

const Vector* Decoder::decodeVector(Reader& r, uint16_t elemDesc, uint32_t depth) {
  uint32_t n = r.u32();
  if (!r.ok() || uint64_t(n) * 4 > r.remaining()) {
    fail(ErrorCode::ProtocolViolation);
    return nullptr;
  }
  size_t sz = sizeof(Vector) + (n ? n - 1 : 0) * sizeof(Value);
  auto* v = static_cast<Vector*>(arena_.alloc(sz));
  if (!v) {
    fail(ErrorCode::ResourceLimit);
    return nullptr;
  }
  v->n = n;
  for (uint32_t i = 0; i < n; ++i) new (&v->items[i]) Value();
  for (uint32_t i = 0; i < n; ++i) {
    if (!decodeDesc(r, elemDesc, v->items[i], depth)) return nullptr;
  }
  return v;
}

bool Decoder::decodeDesc(Reader& r, uint16_t descIdx, Value& out, uint32_t depth) {
  const TypeDesc& d = kDescs[descIdx];
  switch (d.kind) {
    case DescKind::Int:
    case DescKind::Flags:
      out.kind = VKind::Int;
      out.i = r.i32();
      break;
    case DescKind::Long:
      out.kind = VKind::Long;
      out.l = r.i64();
      break;
    case DescKind::Double:
      out.kind = VKind::Double;
      out.d = r.f64();
      break;
    case DescKind::Int128:
    case DescKind::Int256: {
      ByteView v = r.raw(d.kind == DescKind::Int128 ? 16 : 32);
      out.kind = VKind::Bytes;
      out.s.p = v.data();
      out.s.n = uint32_t(v.size());
      break;
    }
    case DescKind::String: {
      ByteView v = r.bytes();
      out.kind = VKind::Bytes;
      out.s.p = v.data();
      out.s.n = uint32_t(v.size());
      break;
    }
    case DescKind::Bool: {
      uint32_t c = r.u32();
      if (c != kBoolTrue && c != kBoolFalse) return fail(ErrorCode::ProtocolViolation);
      out.kind = VKind::Bool;
      out.b = c == kBoolTrue;
      break;
    }
    case DescKind::True:
      out.kind = VKind::Bool;
      out.b = true;
      break;
    case DescKind::Boxed:
    case DescKind::Any: {
      uint32_t id = r.u32();
      if (!r.ok()) return fail(ErrorCode::ProtocolViolation);
      int idx = findCtor(id);
      if (idx < 0) {
        unknownId_ = id;
        return fail(ErrorCode::SchemaUnsupported);
      }
      if (d.kind == DescKind::Boxed && kCtors[idx].type != d.arg) return fail(ErrorCode::ProtocolViolation);
      const Object* o = decodeCtor(r, uint16_t(idx), id, depth + 1);
      if (!o) return false;
      out.kind = VKind::Object;
      out.o = o;
      break;
    }
    case DescKind::Bare: {
      const Object* o = decodeCtor(r, d.arg, kCtors[d.arg].id, depth + 1);
      if (!o) return false;
      out.kind = VKind::Object;
      out.o = o;
      break;
    }
    case DescKind::Vector:
      if (r.u32() != kVector) return fail(ErrorCode::ProtocolViolation);
      [[fallthrough]];
    case DescKind::BareVector: {
      const Vector* v = decodeVector(r, d.arg, depth);
      if (!v) return false;
      out.kind = VKind::Vector;
      out.v = v;
      break;
    }
  }
  if (!r.ok()) return fail(ErrorCode::ProtocolViolation);
  return true;
}

}  // namespace tgr::tl
