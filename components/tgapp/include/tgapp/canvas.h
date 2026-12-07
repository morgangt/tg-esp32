// 1-bit canvas over an e-ink framebuffer: rows of width/8 bytes, MSB is the
// leftmost pixel, bit set = white (the FreeInk/EInkDisplay convention).
#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "tgapp/font.h"

namespace qr {
class Code;
}

namespace tgapp {

uint32_t nextCodepoint(std::string_view s, size_t& i);  // U+FFFD on bad UTF-8

class Canvas {
 public:
  Canvas(uint8_t* buf, int width, int height) : buf_(buf), w_(width), h_(height) {}
  int width() const { return w_; }
  int height() const { return h_; }
  uint8_t* buffer() { return buf_; }

  void clear();  // white
  void pixel(int x, int y, bool black);
  void fillRect(int x, int y, int w, int h, bool black);
  void rect(int x, int y, int w, int h, int thickness = 1);
  void hline(int x, int y, int w) { fillRect(x, y, w, 1, true); }

  // Draws UTF-8 text with the pen at (x, baseline). With maxWidth > 0 the text
  // is cut with an ellipsis to fit. Returns the drawn width.
  int text(const Font& f, int x, int baseline, std::string_view s, bool black = true, int maxWidth = 0);
  static int measure(const Font& f, std::string_view s);
  // Fits `s` into `maxWidth`: returns the longest prefix (code point boundary)
  // that fits with an ellipsis appended, or `s` itself.
  static std::string ellipsize(const Font& f, std::string_view s, int maxWidth);
  // Word wrap; '\n' forces a break. Returns lines (at most maxLines; the last
  // one is ellipsized when text remains).
  static std::vector<std::string> wrap(const Font& f, std::string_view s, int width, int maxLines = 1000);

  void qr(const qr::Code& code, int x, int y, int scale);

  // Test hook: every drawn string is appended here when set.
  std::vector<std::string>* textLog = nullptr;

 private:
  void glyph(const Font& f, const Glyph* g, int x, int baseline, bool black);
  uint8_t* buf_;
  int w_, h_;
};

}  // namespace tgapp
