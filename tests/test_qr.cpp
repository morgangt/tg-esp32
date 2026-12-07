// QR encoder: structural checks plus a round trip through libzbar when the
// system has it (loaded at run time, skipped otherwise).
#include <dlfcn.h>

#include <cstring>
#include <string>
#include <vector>

#include "qrcode/qrcode.h"
#include "test.h"

namespace {

struct Zbar {
  void* h = nullptr;
  void* (*scannerCreate)();
  int (*scannerSetConfig)(void*, int, int, int);
  void (*scannerDestroy)(void*);
  void* (*imageCreate)();
  void (*imageSetFormat)(void*, unsigned long);
  void (*imageSetSize)(void*, unsigned, unsigned);
  void (*imageSetData)(void*, const void*, unsigned long, void (*)(void*));
  void (*imageDestroy)(void*);
  int (*scanImage)(void*, void*);
  const void* (*firstSymbol)(const void*);
  const char* (*symbolData)(const void*);
  unsigned (*symbolLength)(const void*);

  bool load() {
    h = dlopen("libzbar.so.0", RTLD_NOW);
    if (!h) return false;
#define SYM(f, n) *reinterpret_cast<void**>(&f) = dlsym(h, n); if (!f) return false
    SYM(scannerCreate, "zbar_image_scanner_create");
    SYM(scannerSetConfig, "zbar_image_scanner_set_config");
    SYM(scannerDestroy, "zbar_image_scanner_destroy");
    SYM(imageCreate, "zbar_image_create");
    SYM(imageSetFormat, "zbar_image_set_format");
    SYM(imageSetSize, "zbar_image_set_size");
    SYM(imageSetData, "zbar_image_set_data");
    SYM(imageDestroy, "zbar_image_destroy");
    SYM(scanImage, "zbar_scan_image");
    SYM(firstSymbol, "zbar_image_first_symbol");
    SYM(symbolData, "zbar_symbol_get_data");
    SYM(symbolLength, "zbar_symbol_get_data_length");
#undef SYM
    return true;
  }

  bool decode(const qr::Code& c, std::string& out) {
    const int scale = 4, quiet = 4;
    int dim = (c.size() + 2 * quiet) * scale;
    std::vector<uint8_t> px(size_t(dim) * dim);
    for (int y = 0; y < dim; ++y)
      for (int x = 0; x < dim; ++x)
        px[size_t(y) * dim + x] = c.module(x / scale - quiet, y / scale - quiet) ? 0 : 255;
    void* sc = scannerCreate();
    scannerSetConfig(sc, 0, 0, 1);  // all symbologies, ZBAR_CFG_ENABLE
    void* img = imageCreate();
    imageSetFormat(img, 0x30303859UL);  // 'Y800'
    imageSetSize(img, unsigned(dim), unsigned(dim));
    imageSetData(img, px.data(), px.size(), nullptr);
    int n = scanImage(sc, img);
    bool ok = false;
    if (n > 0) {
      const void* sym = firstSymbol(img);
      if (sym) {
        out.assign(symbolData(sym), symbolLength(sym));
        ok = true;
      }
    }
    imageDestroy(img);
    scannerDestroy(sc);
    return ok;
  }
};

Zbar& zbar() {
  static Zbar z;
  static bool loaded = z.load();
  if (!loaded) z.h = nullptr;
  return z;
}

std::string payload(size_t n, unsigned seed) {
  std::string s = "tg://login?token=";
  const char* al = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  while (s.size() < n) {
    seed = seed * 1103515245u + 12345u;
    s.push_back(al[(seed >> 16) & 63]);
  }
  s.resize(n);
  return s;
}

}  // namespace

TEST(qr_structure) {
  qr::Code c;
  std::string s = payload(60, 1);
  REQUIRE(c.encode(reinterpret_cast<const uint8_t*>(s.data()), s.size(), qr::Ecc::Medium));
  CHECK_EQ(c.version(), 4);  // 60 bytes at M fit in version 4 (62 byte capacity)
  CHECK_EQ(c.size(), 33);
  // Finder pattern corners are dark, separators light.
  CHECK(c.module(0, 0) && c.module(6, 6) && !c.module(7, 7) && c.module(32, 0) && c.module(0, 32));
  CHECK(c.module(8, c.size() - 8));  // dark module
  CHECK(!c.module(-1, 0) && !c.module(0, 33));
  std::string big(3000, 'x');
  CHECK(!c.encode(reinterpret_cast<const uint8_t*>(big.data()), big.size(), qr::Ecc::Medium));
  CHECK(!c.encode(reinterpret_cast<const uint8_t*>(s.data()), s.size(), qr::Ecc::High, 1, 3));
}

TEST(qr_zbar_round_trip) {
  Zbar& z = zbar();
  if (!z.h) {
    std::fprintf(stderr, "  (libzbar not found, round trip skipped)\n");
    return;
  }
  int checked = 0;
  const size_t lens[] = {1, 17, 43, 60, 77, 100, 150, 200, 300, 500, 900, 1400};
  for (size_t len : lens)
    for (int e = 0; e < 4; ++e)
      for (int mask = -1; mask < 8; mask += (len == 60 ? 1 : 9)) {
        std::string s = payload(len, unsigned(len * 7 + e));
        qr::Code c;
        if (!c.encode(reinterpret_cast<const uint8_t*>(s.data()), s.size(), qr::Ecc(e), 1, 40, mask)) continue;
        std::string got;
        bool ok = z.decode(c, got);
        if (!ok || got != s)
          std::fprintf(stderr, "  mismatch len=%zu ecc=%d ver=%d mask=%d\n", len, e, c.version(), c.mask());
        CHECK(ok && got == s);
        ++checked;
      }
  std::fprintf(stderr, "  %d codes decoded by zbar\n", checked);
  CHECK(checked > 40);
}

TEST_MAIN()
