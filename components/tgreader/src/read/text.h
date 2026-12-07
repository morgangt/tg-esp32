// Text helpers: UTF-16 entity ranges -> UTF-8 byte ranges (spec 5.5).
#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace tgr::read {

// Converts a UTF-16 code unit offset into a UTF-8 byte offset of `text`.
// Fails if the offset is past the end or falls inside a surrogate pair.
bool utf16ToByte(std::string_view text, uint32_t u16, uint32_t& byteOut);

// Converts [offset, offset+length) in UTF-16 units. Checks overflow.
bool utf16RangeToBytes(std::string_view text, int64_t offset, int64_t length, uint32_t& byteOff,
                       uint32_t& byteLen);

// Truncates to at most maxBytes on a code point boundary.
std::string_view truncateUtf8(std::string_view s, size_t maxBytes);

}  // namespace tgr::read
