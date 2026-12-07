#include "qrcode/qrcode.h"

#include <algorithm>
#include <cstdlib>

namespace qr {
namespace {

const int8_t kEccPerBlock[4][41] = {
    {-1, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28,
     28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30},
    {-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26,
     26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28},
    {-1, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30,
     28, 30, 30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30},
    {-1, 17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28,
     30, 24, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30},
};
const int8_t kBlocks[4][41] = {
    {-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8,
     8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25},
    {-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16,
     17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49},
    {-1, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20,
     23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68},
    {-1, 1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25,
     25, 34, 30, 32, 35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81},
};
const uint8_t kFormatEcc[4] = {1, 0, 3, 2};  // L, M, Q, H

int rawDataModules(int ver) {
  int r = (16 * ver + 128) * ver + 64;
  if (ver >= 2) {
    int n = ver / 7 + 2;
    r -= (25 * n - 10) * n - 55;
    if (ver >= 7) r -= 36;
  }
  return r;
}

int dataCodewords(int ver, Ecc e) {
  int ei = int(e);
  return rawDataModules(ver) / 8 - kEccPerBlock[ei][ver] * kBlocks[ei][ver];
}

uint8_t gfMul(uint8_t x, uint8_t y) {
  int z = 0;
  for (int i = 7; i >= 0; --i) {
    z = (z << 1) ^ ((z >> 7) * 0x11D);
    z ^= ((y >> i) & 1) * x;
  }
  return uint8_t(z);
}

std::vector<uint8_t> rsDivisor(int degree) {
  std::vector<uint8_t> r(size_t(degree), 0);
  r.back() = 1;
  uint8_t root = 1;
  for (int i = 0; i < degree; ++i) {
    for (size_t j = 0; j < r.size(); ++j) {
      r[j] = gfMul(r[j], root);
      if (j + 1 < r.size()) r[j] ^= r[j + 1];
    }
    root = gfMul(root, 0x02);
  }
  return r;
}

std::vector<uint8_t> rsRemainder(const uint8_t* data, size_t len, const std::vector<uint8_t>& div) {
  std::vector<uint8_t> r(div.size(), 0);
  for (size_t k = 0; k < len; ++k) {
    uint8_t factor = data[k] ^ r[0];
    r.erase(r.begin());
    r.push_back(0);
    for (size_t i = 0; i < r.size(); ++i) r[i] ^= gfMul(div[i], factor);
  }
  return r;
}

std::vector<int> alignmentPositions(int ver) {
  if (ver == 1) return {};
  int n = ver / 7 + 2;
  int step = (ver * 8 + n * 3 + 5) / (n * 4 - 4) * 2;
  std::vector<int> r(static_cast<size_t>(n));
  r[0] = 6;
  int pos = ver * 4 + 17 - 7;
  for (int i = n - 1; i >= 1; --i, pos -= step) r[size_t(i)] = pos;
  return r;
}

}  // namespace

void Code::setFunction(int x, int y, bool dark) {
  modules_[size_t(y) * size_ + x] = dark;
  function_[size_t(y) * size_ + x] = 1;
}

void Code::drawFinder(int x, int y) {
  for (int dy = -4; dy <= 4; ++dy)
    for (int dx = -4; dx <= 4; ++dx) {
      int d = std::max(std::abs(dx), std::abs(dy));
      int xx = x + dx, yy = y + dy;
      if (xx >= 0 && xx < size_ && yy >= 0 && yy < size_) setFunction(xx, yy, d != 2 && d != 4);
    }
}

void Code::drawAlignment(int x, int y) {
  for (int dy = -2; dy <= 2; ++dy)
    for (int dx = -2; dx <= 2; ++dx) setFunction(x + dx, y + dy, std::max(std::abs(dx), std::abs(dy)) != 1);
}

void Code::drawFormatBits(int mask) {
  int data = kFormatEcc[int(ecc_)] << 3 | mask;
  int rem = data;
  for (int i = 0; i < 10; ++i) rem = (rem << 1) ^ ((rem >> 9) * 0x537);
  int bits = (data << 10 | rem) ^ 0x5412;
  auto bit = [&](int i) { return ((bits >> i) & 1) != 0; };
  for (int i = 0; i <= 5; ++i) setFunction(8, i, bit(i));
  setFunction(8, 7, bit(6));
  setFunction(8, 8, bit(7));
  setFunction(7, 8, bit(8));
  for (int i = 9; i < 15; ++i) setFunction(14 - i, 8, bit(i));
  for (int i = 0; i < 8; ++i) setFunction(size_ - 1 - i, 8, bit(i));
  for (int i = 8; i < 15; ++i) setFunction(8, size_ - 15 + i, bit(i));
  setFunction(8, size_ - 8, true);  // dark module
}

void Code::drawVersion() {
  if (version_ < 7) return;
  int rem = version_;
  for (int i = 0; i < 12; ++i) rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
  long bits = long(version_) << 12 | rem;
  for (int i = 0; i < 18; ++i) {
    bool b = ((bits >> i) & 1) != 0;
    int a = size_ - 11 + i % 3, c = i / 3;
    setFunction(a, c, b);
    setFunction(c, a, b);
  }
}

void Code::drawFunctionPatterns() {
  for (int i = 0; i < size_; ++i) {
    setFunction(6, i, i % 2 == 0);
    setFunction(i, 6, i % 2 == 0);
  }
  drawFinder(3, 3);
  drawFinder(size_ - 4, 3);
  drawFinder(3, size_ - 4);
  std::vector<int> al = alignmentPositions(version_);
  size_t n = al.size();
  for (size_t i = 0; i < n; ++i)
    for (size_t j = 0; j < n; ++j) {
      if ((i == 0 && j == 0) || (i == 0 && j == n - 1) || (i == n - 1 && j == 0)) continue;
      drawAlignment(al[i], al[j]);
    }
  drawFormatBits(0);  // reserve; real bits drawn after masking
  drawVersion();
}

std::vector<uint8_t> Code::addEccAndInterleave(const std::vector<uint8_t>& data) const {
  int ei = int(ecc_);
  int numBlocks = kBlocks[ei][version_];
  int eccLen = kEccPerBlock[ei][version_];
  int raw = rawDataModules(version_) / 8;
  int numShort = numBlocks - raw % numBlocks;
  int shortLen = raw / numBlocks;
  std::vector<uint8_t> div = rsDivisor(eccLen);
  std::vector<std::vector<uint8_t>> blocks;
  size_t k = 0;
  for (int i = 0; i < numBlocks; ++i) {
    size_t datLen = size_t(shortLen - eccLen + (i < numShort ? 0 : 1));
    std::vector<uint8_t> blk(data.begin() + long(k), data.begin() + long(k + datLen));
    k += datLen;
    std::vector<uint8_t> e = rsRemainder(blk.data(), blk.size(), div);
    if (i < numShort) blk.push_back(0);
    blk.insert(blk.end(), e.begin(), e.end());
    blocks.push_back(std::move(blk));
  }
  std::vector<uint8_t> out;
  out.reserve(size_t(raw));
  for (size_t i = 0; i < blocks[0].size(); ++i)
    for (size_t j = 0; j < blocks.size(); ++j)
      if (i != size_t(shortLen - eccLen) || j >= size_t(numShort)) out.push_back(blocks[j][i]);
  return out;
}

void Code::drawCodewords(const std::vector<uint8_t>& data) {
  size_t i = 0, total = data.size() * 8;
  for (int right = size_ - 1; right >= 1; right -= 2) {
    if (right == 6) right = 5;
    for (int vert = 0; vert < size_; ++vert)
      for (int j = 0; j < 2; ++j) {
        int x = right - j;
        bool upward = ((right + 1) & 2) == 0;
        int y = upward ? size_ - 1 - vert : vert;
        size_t idx = size_t(y) * size_ + x;
        if (!function_[idx] && i < total) {
          modules_[idx] = (data[i >> 3] >> (7 - (i & 7))) & 1;
          ++i;
        }
      }
  }
}

void Code::applyMask(int mask) {
  for (int y = 0; y < size_; ++y)
    for (int x = 0; x < size_; ++x) {
      bool inv;
      switch (mask) {
        case 0: inv = (x + y) % 2 == 0; break;
        case 1: inv = y % 2 == 0; break;
        case 2: inv = x % 3 == 0; break;
        case 3: inv = (x + y) % 3 == 0; break;
        case 4: inv = (x / 3 + y / 2) % 2 == 0; break;
        case 5: inv = x * y % 2 + x * y % 3 == 0; break;
        case 6: inv = (x * y % 2 + x * y % 3) % 2 == 0; break;
        default: inv = ((x + y) % 2 + x * y % 3) % 2 == 0; break;
      }
      size_t idx = size_t(y) * size_ + x;
      if (inv && !function_[idx]) modules_[idx] ^= 1;
    }
}

long Code::penalty() const {
  long p = 0;
  auto at = [&](int x, int y) { return modules_[size_t(y) * size_ + x] != 0; };
  // Rule 1: runs of >= 5 same-colored modules in rows and columns.
  for (int pass = 0; pass < 2; ++pass)
    for (int a = 0; a < size_; ++a) {
      int run = 1;
      for (int b = 1; b < size_; ++b) {
        bool cur = pass ? at(a, b) : at(b, a), prev = pass ? at(a, b - 1) : at(b - 1, a);
        if (cur == prev) {
          ++run;
          if (run == 5) p += 3;
          else if (run > 5) p += 1;
        } else {
          run = 1;
        }
      }
    }
  // Rule 2: 2x2 blocks.
  for (int y = 0; y + 1 < size_; ++y)
    for (int x = 0; x + 1 < size_; ++x) {
      bool c = at(x, y);
      if (c == at(x + 1, y) && c == at(x, y + 1) && c == at(x + 1, y + 1)) p += 3;
    }
  // Rule 3: finder-like 1:1:3:1:1 with 4 light modules on one side.
  static const bool kPat1[11] = {1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0};
  static const bool kPat2[11] = {0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1};
  for (int pass = 0; pass < 2; ++pass)
    for (int a = 0; a < size_; ++a)
      for (int b = 0; b + 11 <= size_; ++b) {
        bool m1 = true, m2 = true;
        for (int k = 0; k < 11 && (m1 || m2); ++k) {
          bool v = pass ? at(a, b + k) : at(b + k, a);
          m1 = m1 && v == kPat1[k];
          m2 = m2 && v == kPat2[k];
        }
        if (m1) p += 40;
        if (m2) p += 40;
      }
  // Rule 4: dark/light balance.
  long dark = 0;
  for (uint8_t m : modules_) dark += m;
  long total = long(size_) * size_;
  long k = (std::labs(dark * 20 - total * 10) + total - 1) / total - 1;
  if (k > 0) p += k * 10;
  return p;
}

bool Code::encode(const uint8_t* data, size_t len, Ecc ecc, int minVersion, int maxVersion, int mask) {
  minVersion = std::max(1, minVersion);
  maxVersion = std::min(40, maxVersion);
  int ver = 0;
  for (int v = minVersion; v <= maxVersion; ++v) {
    int countBits = v < 10 ? 8 : 16;
    size_t need = 4 + size_t(countBits) + len * 8;
    if (len < (size_t(1) << countBits) && need <= size_t(dataCodewords(v, ecc)) * 8) {
      ver = v;
      break;
    }
  }
  if (!ver) return false;
  version_ = ver;
  ecc_ = ecc;
  size_ = ver * 4 + 17;

  // Bit stream: byte mode, count, data, terminator, padding.
  std::vector<uint8_t> bits;
  auto put = [&](uint32_t v, int n) {
    for (int i = n - 1; i >= 0; --i) bits.push_back((v >> i) & 1);
  };
  put(0x4, 4);
  put(uint32_t(len), ver < 10 ? 8 : 16);
  for (size_t i = 0; i < len; ++i) put(data[i], 8);
  size_t capBits = size_t(dataCodewords(ver, ecc)) * 8;
  put(0, int(std::min<size_t>(4, capBits - bits.size())));
  while (bits.size() % 8) bits.push_back(0);
  for (uint8_t padByte = 0xEC; bits.size() < capBits; padByte ^= 0xEC ^ 0x11) put(padByte, 8);
  std::vector<uint8_t> cw(bits.size() / 8, 0);
  for (size_t i = 0; i < bits.size(); ++i) cw[i >> 3] |= uint8_t(bits[i] << (7 - (i & 7)));

  modules_.assign(size_t(size_) * size_, 0);
  function_.assign(size_t(size_) * size_, 0);
  drawFunctionPatterns();
  drawCodewords(addEccAndInterleave(cw));

  if (mask < 0 || mask > 7) {
    long best = -1;
    for (int m = 0; m < 8; ++m) {
      applyMask(m);
      drawFormatBits(m);
      long pen = penalty();
      if (best < 0 || pen < best) {
        best = pen;
        mask = m;
      }
      applyMask(m);  // XOR undo
    }
  }
  mask_ = mask;
  applyMask(mask);
  drawFormatBits(mask);
  return true;
}

}  // namespace qr
