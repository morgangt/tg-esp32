// Decodes a binary TL object from a file and prints its tree (debug tool).
#include <cstdio>
#include <vector>

#include "core/memory.h"
#include "tl/decoder.h"

using namespace tgr;

static void dump(const tl::Value& v, int depth);

static void dumpObj(const tl::Object* o, int depth) {
  std::printf("%s {\n", tl::ctorName(o->ctor));
  const tl::CtorDesc& c = tl::kCtors[o->ctor];
  for (uint16_t i = 0; i < o->n; ++i) {
    if (!o->f[i].present()) continue;
    std::printf("%*s%s = ", depth * 2 + 2, "", tl::paramName(uint16_t(c.paramStart + i)));
    dump(o->f[i], depth + 1);
  }
  std::printf("%*s}\n", depth * 2, "");
}

static void dump(const tl::Value& v, int depth) {
  switch (v.kind) {
    case tl::VKind::Int: std::printf("%d\n", v.i); break;
    case tl::VKind::Long: std::printf("%lld\n", (long long)v.l); break;
    case tl::VKind::Double: std::printf("%g\n", v.d); break;
    case tl::VKind::Bool: std::printf("%s\n", v.b ? "true" : "false"); break;
    case tl::VKind::Bytes: std::printf("\"%.*s\"\n", int(v.s.n > 80 ? 80 : v.s.n), (const char*)v.s.p); break;
    case tl::VKind::Object: dumpObj(v.o, depth); break;
    case tl::VKind::Vector:
      std::printf("[%u]\n", v.v->n);
      for (uint32_t i = 0; i < v.v->n; ++i) {
        std::printf("%*s", depth * 2 + 2, "");
        dump(v.v->items[i], depth + 1);
      }
      break;
    default: std::printf("-\n");
  }
}

int main(int argc, char** argv) {
  if (argc < 2) return 2;
  FILE* f = std::fopen(argv[1], "rb");
  if (!f) return 2;
  std::vector<uint8_t> buf;
  int ch;
  while ((ch = std::fgetc(f)) != EOF) buf.push_back(uint8_t(ch));
  std::fclose(f);
  Arena arena;
  tl::Decoder dec(arena, {64, 1000000});
  tl::Reader r(ByteView(buf.data(), buf.size()));
  const tl::Object* o = dec.decodeObject(r);
  if (!o) {
    std::printf("error %s at offset %zu (next id %08x)\n", errorName(dec.error()), r.pos(), r.peekU32());
    return 1;
  }
  dumpObj(o, 0);
  return 0;
}
