// Unit tests: UTF-16 entity ranges, TL decoder limits, peer cache, inflate.
#include <zlib.h>

#include <cstring>
#include <memory>
#include <string>

#include "client/internal.h"
#include "mtproto/inflate.h"
#include "read/model.h"
#include "read/peer_cache.h"
#include "read/text.h"
#include "test.h"
#include "tl/decoder.h"
#include "tl/gen/tl_gen.h"

using namespace tgr;

namespace {

// user#b1b8cc83 with access_hash (flags.0), first_name (flags.1), optional self/min.
void writeUser(tl::Writer& w, int64_t id, int64_t hash, const char* name, bool self = false, bool min = false) {
  uint32_t flags = 1u | 2u;
  if (self) flags |= 1u << 10;
  if (min) flags |= 1u << 20;
  w.u32(tl::id::user);
  w.u32(flags);
  w.u32(0);  // flags2
  w.i64(id);
  w.i64(hash);
  w.string(name);
}

// channel#7ad15240 with access_hash (flags.13), megagroup optional.
void writeChannel(tl::Writer& w, int64_t id, int64_t hash, const char* title, bool min = false) {
  uint32_t flags = 1u << 13;
  if (min) flags |= 1u << 12;
  w.u32(tl::id::channel);
  w.u32(flags);
  w.u32(0);
  w.i64(id);
  w.i64(hash);
  w.string(title);
  w.u32(tl::id::chatPhotoEmpty);
  w.i32(1700000000);
}

const tl::Object* decodeOne(Arena& arena, const Bytes& data, tl::DecodeLimits lim = {}) {
  tl::Decoder dec(arena, lim);
  tl::Reader r{ByteView(data)};
  return dec.decodeObject(r);
}

}  // namespace

// ------------------------------------------------------------------ text

TEST(utf16_surrogates_and_cyrillic) {
  // "А😀Б": А = 2 bytes / 1 unit, 😀 = 4 bytes / 2 units, Б = 2 bytes / 1 unit.
  std::string s = "\xD0\x90\xF0\x9F\x98\x80\xD0\x91";
  uint32_t bo = 0, bl = 0;
  REQUIRE(read::utf16RangeToBytes(s, 3, 1, bo, bl));
  CHECK_EQ(bo, 6u);
  CHECK_EQ(bl, 2u);
  CHECK_EQ(s.substr(bo, bl), std::string("\xD0\x91"));
  REQUIRE(read::utf16RangeToBytes(s, 1, 2, bo, bl));  // the emoji
  CHECK_EQ(bo, 2u);
  CHECK_EQ(bl, 4u);
  CHECK(!read::utf16RangeToBytes(s, 2, 1, bo, bl));   // inside the surrogate pair
  CHECK(!read::utf16RangeToBytes(s, 3, 2, bo, bl));   // past the end
  CHECK(!read::utf16RangeToBytes(s, -1, 1, bo, bl));
  CHECK(!read::utf16RangeToBytes(s, 0, -1, bo, bl));
  CHECK(!read::utf16RangeToBytes(s, 0x7fffffffLL, 0x7fffffffLL, bo, bl));
  CHECK(!read::utf16RangeToBytes(s, 0, 0, bo, bl));   // empty entities are dropped
  REQUIRE(read::utf16RangeToBytes(s, 0, 4, bo, bl));  // whole text
  CHECK_EQ(bo, 0u);
  CHECK_EQ(bl, 8u);
}

TEST(utf8_truncate_on_boundary) {
  std::string s = "ab\xD0\x90\xF0\x9F\x98\x80";
  CHECK_EQ(read::truncateUtf8(s, 3), std::string_view("ab"));
  CHECK_EQ(read::truncateUtf8(s, 4), std::string_view("ab\xD0\x90"));
  CHECK_EQ(read::truncateUtf8(s, 7), std::string_view("ab\xD0\x90"));
  CHECK_EQ(read::truncateUtf8(s, 100), std::string_view(s));
}

TEST(entities_damaged_spoiler_hides_text) {
  std::string text = "\xD0\x90\xF0\x9F\x98\x80\xD0\x91";
  tl::Writer w;
  w.vectorHeader(4);
  w.u32(tl::id::messageEntityBold);
  w.i32(3);
  w.i32(1);
  w.u32(tl::id::messageEntityTextUrl);
  w.i32(0);
  w.i32(1);
  w.string("https://example.org");
  w.u32(tl::id::messageEntityBold);  // inside a surrogate pair -> dropped
  w.i32(2);
  w.i32(1);
  w.u32(tl::id::messageEntitySpoiler);  // past the end -> dropped, text hidden
  w.i32(0);
  w.i32(10);
  Bytes data = w.take();
  Arena arena;
  tl::Decoder dec(arena, {});
  tl::Reader r{ByteView(data)};
  const tl::Vector* v = dec.decodeObjectVector(r);
  REQUIRE(v);
  auto tracker = std::make_shared<PageTracker>();
  PageImpl page(PageKind::History, tracker);
  Message m;
  read::convertEntities(page, text, v, m);
  REQUIRE(m.entityCount == 2);
  CHECK(m.entities[0].type == EntityType::Bold);
  CHECK_EQ(m.entities[0].offset, 6u);
  CHECK_EQ(m.entities[0].length, 2u);
  CHECK(m.entities[1].type == EntityType::TextUrl);
  CHECK_EQ(m.entities[1].extra.view(), std::string_view("https://example.org"));
  CHECK(m.textHidden);
}

// --------------------------------------------------------------- decoder

TEST(decoder_basic_and_truncation) {
  tl::Writer w;
  writeUser(w, 42, 0x1122334455667788LL, "Alice");
  Bytes data = w.take();
  Arena arena;
  const tl::Object* u = decodeOne(arena, data);
  REQUIRE(u);
  CHECK(u->is(tl::id::user));
  CHECK_EQ((*u)[tl::f::user::id].asLong(), 42);
  CHECK_EQ((*u)[tl::f::user::first_name].str(), std::string_view("Alice"));
  CHECK(!(*u)[tl::f::user::last_name].present());
  CHECK(!(*u)[tl::f::user::self].asBool());
  // Every proper prefix must fail cleanly.
  for (size_t n = 0; n < data.size(); ++n) {
    Bytes cut(data.begin(), data.begin() + long(n));
    Arena a2;
    tl::Decoder dec(a2, {});
    tl::Reader r{ByteView(cut)};
    CHECK(dec.decodeObject(r) == nullptr);
    CHECK(dec.error() != ErrorCode::Ok);
  }
}

TEST(decoder_unknown_constructor) {
  tl::Writer w;
  w.u32(0xdeadbeef);
  w.u32(0);
  Bytes data = w.take();
  Arena arena;
  tl::Decoder dec(arena, {});
  tl::Reader r{ByteView(data)};
  CHECK(dec.decodeObject(r) == nullptr);
  CHECK_EQ(dec.unknownId(), 0xdeadbeefu);
}

TEST(decoder_object_limit) {
  // Vector of 100 users with a limit of 50 objects.
  tl::Writer w;
  w.vectorHeader(100);
  for (int i = 0; i < 100; ++i) writeUser(w, i + 1, i + 1000, "u");
  Bytes data = w.take();
  {
    Arena arena;
    tl::Decoder dec(arena, {16, 50});
    tl::Reader r{ByteView(data)};
    CHECK(dec.decodeObjectVector(r) == nullptr);
    CHECK(dec.error() == ErrorCode::ResourceLimit);
  }
  {
    Arena arena;
    tl::Decoder dec(arena, {});
    tl::Reader r{ByteView(data)};
    const tl::Vector* v = dec.decodeObjectVector(r);
    REQUIRE(v);
    CHECK_EQ(v->size(), 100u);
  }
}

TEST(decoder_huge_vector_count_rejected_before_alloc) {
  tl::Writer w;
  w.vectorHeader(0x7fffffff);
  Bytes data = w.take();
  Arena arena;
  tl::Decoder dec(arena, {});
  tl::Reader r{ByteView(data)};
  CHECK(dec.decodeObjectVector(r) == nullptr);
  CHECK(arena.used() < 4096);
}

TEST(decoder_depth_limit) {
  // textConcat nests RichText arbitrarily deep: textConcat([textConcat([...])]).
  int depth = 40;
  tl::Writer w;
  for (int i = 0; i < depth; ++i) {
    w.u32(tl::id::textConcat);
    w.vectorHeader(1);
  }
  w.u32(tl::id::textEmpty);
  Bytes data = w.take();
  {
    Arena arena;
    tl::Decoder dec(arena, {16, 8192});
    tl::Reader r{ByteView(data)};
    CHECK(dec.decodeObject(r) == nullptr);
    CHECK(dec.error() == ErrorCode::ResourceLimit);
  }
  {
    Arena arena;
    tl::Decoder dec(arena, {64, 8192});
    tl::Reader r{ByteView(data)};
    CHECK(dec.decodeObject(r) != nullptr);
  }
}

// ------------------------------------------------------------ peer cache

TEST(peer_cache_full_and_min) {
  read::PeerCache cache;
  tl::Writer w;
  w.vectorHeader(3);
  writeUser(w, 10, 1010, "Bob");
  writeUser(w, 11, 0, "Min", false, true);  // min: hash unusable
  writeUser(w, 99, 9999, "Me", true);
  Bytes users = w.take();
  tl::Writer wc;
  wc.vectorHeader(1);
  writeChannel(wc, 500, 5005, "News");
  Bytes chats = wc.take();

  Arena arena;
  tl::Decoder dec(arena, {});
  tl::Reader ru{ByteView(users)};
  const tl::Vector* uv = dec.decodeObjectVector(ru);
  tl::Reader rc{ByteView(chats)};
  const tl::Vector* cv = dec.decodeObjectVector(rc);
  REQUIRE(uv && cv);
  cache.absorbUsers(uv);
  cache.absorbChats(cv);

  api::InputPeer ip;
  REQUIRE(cache.inputPeer({PeerType::User, 10}, 99, ip));
  CHECK(ip.kind == api::InputPeer::Kind::User);
  CHECK_EQ(ip.accessHash, 1010);
  REQUIRE(cache.inputPeer({PeerType::User, 99}, 99, ip));
  CHECK(ip.kind == api::InputPeer::Kind::Self);
  REQUIRE(cache.inputPeer({PeerType::Chat, 7}, 99, ip));  // basic group: id only
  CHECK(ip.kind == api::InputPeer::Kind::Chat);
  CHECK(!cache.inputPeer({PeerType::User, 12345}, 99, ip));
  CHECK(!cache.inputPeer({PeerType::User, 11}, 99, ip));   // min without context

  // Seen in channel 500 message 77 -> inputPeerUserFromMessage.
  cache.noteContext({PeerType::User, 11}, {PeerType::Channel, 500}, 77);
  REQUIRE(cache.inputPeer({PeerType::User, 11}, 99, ip));
  CHECK(ip.kind == api::InputPeer::Kind::UserFromMessage);
  CHECK_EQ(ip.msgId, 77);
  CHECK(ip.ctxKind == api::InputPeer::Kind::Channel);
  CHECK_EQ(ip.ctxHash, 5005);

  // A later min object must not clobber the full hash.
  tl::Writer w2;
  w2.vectorHeader(1);
  writeUser(w2, 10, 0, "Bob", false, true);
  Bytes upd = w2.take();
  tl::Reader r2{ByteView(upd)};
  const tl::Vector* uv2 = dec.decodeObjectVector(r2);
  REQUIRE(uv2);
  cache.absorbUsers(uv2);
  REQUIRE(cache.inputPeer({PeerType::User, 10}, 99, ip));
  CHECK_EQ(ip.accessHash, 1010);
}

// --------------------------------------------------------------- inflate

TEST(inflate_bounded) {
  std::string plain(200000, 'x');
  uLongf cap = compressBound(uLong(plain.size()));
  Bytes packed(cap);
  REQUIRE(compress(packed.data(), &cap, reinterpret_cast<const Bytef*>(plain.data()), uLong(plain.size())) == Z_OK);
  packed.resize(cap);
  LargeBuf out;
  REQUIRE(mt::inflateBounded(ByteView(packed), out, 1 << 20));
  CHECK_EQ(out.size(), plain.size());
  CHECK(std::memcmp(out.data(), plain.data(), plain.size()) == 0);
  CHECK(!mt::inflateBounded(ByteView(packed), out, 100000));   // bomb guard
  Bytes cut(packed.begin(), packed.begin() + long(packed.size() / 2));
  CHECK(!mt::inflateBounded(ByteView(cut), out, 1 << 20));     // truncated
  Bytes junk(64, 0x5a);
  CHECK(!mt::inflateBounded(ByteView(junk), out, 1 << 20));
}

TEST_MAIN()
