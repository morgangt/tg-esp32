#include "tgapp/canvas.h"

#include <algorithm>
#include <cstring>

#include "qrcode/qrcode.h"

namespace tgapp {

const Glyph* Font::find(uint32_t cp) const {
  int lo = 0, hi = int(count) - 1;
  while (lo <= hi) {
    int mid = (lo + hi) / 2;
    if (glyphs[mid].cp == cp) return &glyphs[mid];
    if (glyphs[mid].cp < cp) lo = mid + 1;
    else hi = mid - 1;
  }
  return nullptr;
}

uint32_t nextCodepoint(std::string_view s, size_t& i) {
  uint8_t c = uint8_t(s[i]);
  if (c < 0x80) {
    ++i;
    return c;
  }
  size_t n;
  uint32_t cp;
  if (c >= 0xC2 && c <= 0xDF) n = 1, cp = c & 0x1F;
  else if (c >= 0xE0 && c <= 0xEF) n = 2, cp = c & 0x0F;
  else if (c >= 0xF0 && c <= 0xF4) n = 3, cp = c & 0x07;
  else {
    ++i;
    return 0xFFFD;
  }
  if (i + n >= s.size()) {
    ++i;
    return 0xFFFD;
  }
  for (size_t k = 1; k <= n; ++k) {
    uint8_t cc = uint8_t(s[i + k]);
    if ((cc & 0xC0) != 0x80) {
      ++i;
      return 0xFFFD;
    }
    cp = cp << 6 | (cc & 0x3F);
  }
  i += n + 1;
  if ((n == 2 && cp < 0x800) || (n == 3 && (cp < 0x10000 || cp > 0x10FFFF)) || (cp >= 0xD800 && cp < 0xE000))
    return 0xFFFD;
  return cp;
}

void Canvas::clear() { std::memset(buf_, 0xFF, size_t(w_ / 8) * h_); }

void Canvas::pixel(int x, int y, bool black) {
  if (x < 0 || y < 0 || x >= w_ || y >= h_) return;
  uint8_t& byte = buf_[size_t(y) * (w_ / 8) + x / 8];
  uint8_t mask = uint8_t(0x80 >> (x & 7));
  if (black) byte &= uint8_t(~mask);
  else byte |= mask;
}

void Canvas::fillRect(int x, int y, int w, int h, bool black) {
  int x0 = std::max(0, x), y0 = std::max(0, y), x1 = std::min(w_, x + w), y1 = std::min(h_, y + h);
  for (int yy = y0; yy < y1; ++yy)
    for (int xx = x0; xx < x1; ++xx) pixel(xx, yy, black);
}

void Canvas::rect(int x, int y, int w, int h, int t) {
  fillRect(x, y, w, t, true);
  fillRect(x, y + h - t, w, t, true);
  fillRect(x, y, t, h, true);
  fillRect(x + w - t, y, t, h, true);
}

namespace {
int missingAdvance(const Font& f) { return f.ascent * 2 / 3; }
int advanceOf(const Font& f, uint32_t cp) {
  if (cp == '\n') return 0;
  const Glyph* g = f.find(cp);
  return g ? g->adv : missingAdvance(f);
}
}  // namespace

void Canvas::glyph(const Font& f, const Glyph* g, int x, int baseline, bool black) {
  if (!g) {  // placeholder box for code points the font lacks (emoji etc.)
    int w = missingAdvance(f) - 2, h = f.ascent * 3 / 4;
    for (int i = 0; i < w; ++i) {
      pixel(x + 1 + i, baseline - h, black);
      pixel(x + 1 + i, baseline - 1, black);
    }
    for (int j = 0; j < h; ++j) {
      pixel(x + 1, baseline - h + j, black);
      pixel(x + w, baseline - h + j, black);
    }
    return;
  }
  const uint8_t* p = f.bits + g->off;
  uint32_t bit = 0;
  for (int yy = 0; yy < g->h; ++yy)
    for (int xx = 0; xx < g->w; ++xx, ++bit)
      if (p[bit >> 3] & (0x80 >> (bit & 7))) pixel(x + g->xoff + xx, baseline + g->yoff + yy, black);
}

int Canvas::measure(const Font& f, std::string_view s) {
  int w = 0;
  for (size_t i = 0; i < s.size();) w += advanceOf(f, nextCodepoint(s, i));
  return w;
}

std::string Canvas::ellipsize(const Font& f, std::string_view s, int maxWidth) {
  if (maxWidth <= 0 || measure(f, s) <= maxWidth) return std::string(s);
  int ell = advanceOf(f, 0x2026);
  int w = 0;
  size_t cut = 0;
  for (size_t i = 0; i < s.size();) {
    size_t start = i;
    int a = advanceOf(f, nextCodepoint(s, i));
    if (w + a + ell > maxWidth) break;
    w += a;
    cut = i;
    (void)start;
  }
  std::string out(s.substr(0, cut));
  while (!out.empty() && out.back() == ' ') out.pop_back();
  return out + "\xE2\x80\xA6";
}

int Canvas::text(const Font& f, int x, int baseline, std::string_view s, bool black, int maxWidth) {
  std::string tmp;
  if (maxWidth > 0 && measure(f, s) > maxWidth) {
    tmp = ellipsize(f, s, maxWidth);
    s = tmp;
  }
  if (textLog) textLog->push_back(black ? std::string(s) : "[inv]" + std::string(s));
  int pen = x;
  for (size_t i = 0; i < s.size();) {
    uint32_t cp = nextCodepoint(s, i);
    if (cp == '\n') continue;
    const Glyph* g = f.find(cp);
    glyph(f, g, pen, baseline, black);
    pen += g ? g->adv : missingAdvance(f);
  }
  return pen - x;
}

std::vector<std::string> Canvas::wrap(const Font& f, std::string_view s, int width, int maxLines) {
  std::vector<std::string> lines;
  std::string cur;
  int curW = 0;
  size_t i = 0;
  auto flush = [&]() {
    while (!cur.empty() && cur.back() == ' ') cur.pop_back();
    lines.push_back(cur);
    cur.clear();
    curW = 0;
  };
  while (i < s.size()) {
    if (int(lines.size()) >= maxLines) break;
    if (s[i] == '\n') {
      flush();
      ++i;
      continue;
    }
    // Next word (including trailing spaces).
    size_t j = i;
    while (j < s.size() && s[j] != ' ' && s[j] != '\n') ++j;
    size_t k = j;
    while (k < s.size() && s[k] == ' ') ++k;
    std::string_view word = s.substr(i, j - i);
    int ww = measure(f, word);
    if (curW > 0 && curW + ww > width) flush();
    if (ww > width) {  // break a long word by code points
      for (size_t p = 0; p < word.size();) {
        size_t q = p;
        uint32_t cp = nextCodepoint(word, q);
        int a = advanceOf(f, cp);
        if (curW + a > width && curW > 0) {
          flush();
          if (int(lines.size()) >= maxLines) break;
        }
        cur.append(word.substr(p, q - p));
        curW += a;
        p = q;
      }
    } else {
      cur.append(word);
      curW += ww;
    }
    if (k > j) {
      cur.push_back(' ');
      curW += advanceOf(f, ' ');
    }
    i = k;
  }
  if (!cur.empty() && int(lines.size()) < maxLines) flush();
  if (int(lines.size()) >= maxLines && i < s.size() && !lines.empty())
    lines.back() = ellipsize(f, lines.back() + "\xE2\x80\xA6\xE2\x80\xA6", width);
  return lines;
}

void Canvas::qr(const qr::Code& code, int x, int y, int scale) {
  for (int my = 0; my < code.size(); ++my)
    for (int mx = 0; mx < code.size(); ++mx)
      if (code.module(mx, my)) fillRect(x + mx * scale, y + my * scale, scale, scale, true);
}

}  // namespace tgapp
