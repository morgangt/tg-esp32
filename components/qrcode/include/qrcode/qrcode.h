// Minimal QR Code encoder (ISO/IEC 18004, byte mode, versions 1-40) for the
// login QR on e-ink screens and in the Linux CLI. No heap beyond std::vector,
// no dependencies.
#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace qr {

enum class Ecc : uint8_t { Low = 0, Medium = 1, Quartile = 2, High = 3 };

class Code {
 public:
  // Encodes `len` bytes with the smallest version in [minVersion, maxVersion]
  // that fits. Returns false if the data does not fit. `mask` = -1 selects the
  // mask with the lowest penalty.
  bool encode(const uint8_t* data, size_t len, Ecc ecc, int minVersion = 1, int maxVersion = 40,
              int mask = -1);

  int version() const { return version_; }
  int size() const { return size_; }
  int mask() const { return mask_; }
  // true = dark module. Out of range coordinates are light (quiet zone).
  bool module(int x, int y) const {
    return x >= 0 && y >= 0 && x < size_ && y < size_ && modules_[size_t(y) * size_ + x];
  }

 private:
  void drawFunctionPatterns();
  void drawFormatBits(int mask);
  void drawVersion();
  void drawFinder(int x, int y);
  void drawAlignment(int x, int y);
  void setFunction(int x, int y, bool dark);
  void drawCodewords(const std::vector<uint8_t>& data);
  void applyMask(int mask);
  long penalty() const;
  std::vector<uint8_t> addEccAndInterleave(const std::vector<uint8_t>& data) const;

  int version_ = 0;
  int size_ = 0;
  int mask_ = 0;
  Ecc ecc_ = Ecc::Medium;
  std::vector<uint8_t> modules_;
  std::vector<uint8_t> function_;
};

}  // namespace qr
