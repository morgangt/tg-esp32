#include "tgapp/crosspoint_wifi.h"

#include <cctype>
#include <cstdlib>
#include <map>
#include <memory>

namespace tgapp {
namespace {

// Small JSON reader: enough for CrossPoint's settings files.
struct JValue {
  enum Kind { Null, Bool, Num, Str, Arr, Obj } kind = Null;
  bool b = false;
  double n = 0;
  std::string s;
  std::vector<JValue> a;
  std::map<std::string, JValue> o;
  const JValue* get(const char* k) const {
    auto it = o.find(k);
    return it == o.end() ? nullptr : &it->second;
  }
};

class Parser {
 public:
  explicit Parser(std::string_view t) : t_(t) {}
  bool parse(JValue& v) {
    if (!value(v, 0)) return false;
    ws();
    return i_ == t_.size();
  }

 private:
  void ws() {
    while (i_ < t_.size() && (t_[i_] == ' ' || t_[i_] == '\n' || t_[i_] == '\r' || t_[i_] == '\t')) ++i_;
  }
  bool lit(const char* w) {
    size_t n = std::char_traits<char>::length(w);
    if (t_.substr(i_, n) != w) return false;
    i_ += n;
    return true;
  }
  static void utf8(std::string& o, uint32_t cp) {
    if (cp < 0x80) o.push_back(char(cp));
    else if (cp < 0x800) o.push_back(char(0xC0 | cp >> 6)), o.push_back(char(0x80 | (cp & 0x3F)));
    else if (cp < 0x10000)
      o.push_back(char(0xE0 | cp >> 12)), o.push_back(char(0x80 | (cp >> 6 & 0x3F))), o.push_back(char(0x80 | (cp & 0x3F)));
    else
      o.push_back(char(0xF0 | cp >> 18)), o.push_back(char(0x80 | (cp >> 12 & 0x3F))),
          o.push_back(char(0x80 | (cp >> 6 & 0x3F))), o.push_back(char(0x80 | (cp & 0x3F)));
  }
  bool hex4(uint32_t& v) {
    if (i_ + 4 > t_.size()) return false;
    v = 0;
    for (int k = 0; k < 4; ++k) {
      char c = t_[i_++];
      v <<= 4;
      if (c >= '0' && c <= '9') v |= uint32_t(c - '0');
      else if (c >= 'a' && c <= 'f') v |= uint32_t(c - 'a' + 10);
      else if (c >= 'A' && c <= 'F') v |= uint32_t(c - 'A' + 10);
      else return false;
    }
    return true;
  }
  bool str(std::string& o) {
    if (i_ >= t_.size() || t_[i_] != '"') return false;
    ++i_;
    while (i_ < t_.size()) {
      char c = t_[i_++];
      if (c == '"') return true;
      if (uint8_t(c) < 0x20) return false;
      if (c != '\\') {
        o.push_back(c);
        continue;
      }
      if (i_ >= t_.size()) return false;
      char e = t_[i_++];
      switch (e) {
        case '"': o.push_back('"'); break;
        case '\\': o.push_back('\\'); break;
        case '/': o.push_back('/'); break;
        case 'b': o.push_back('\b'); break;
        case 'f': o.push_back('\f'); break;
        case 'n': o.push_back('\n'); break;
        case 'r': o.push_back('\r'); break;
        case 't': o.push_back('\t'); break;
        case 'u': {
          uint32_t cp;
          if (!hex4(cp)) return false;
          if (cp >= 0xD800 && cp < 0xDC00) {
            uint32_t lo;
            if (!lit("\\u") || !hex4(lo) || lo < 0xDC00 || lo >= 0xE000) return false;
            cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
          } else if (cp >= 0xDC00 && cp < 0xE000) {
            return false;
          }
          utf8(o, cp);
          break;
        }
        default: return false;
      }
    }
    return false;
  }
  bool value(JValue& v, int depth) {
    if (depth > 16) return false;
    ws();
    if (i_ >= t_.size()) return false;
    char c = t_[i_];
    if (c == '{') {
      ++i_;
      v.kind = JValue::Obj;
      ws();
      if (i_ < t_.size() && t_[i_] == '}') return ++i_, true;
      for (;;) {
        ws();
        std::string k;
        if (!str(k)) return false;
        ws();
        if (i_ >= t_.size() || t_[i_++] != ':') return false;
        if (!value(v.o[k], depth + 1)) return false;
        ws();
        if (i_ >= t_.size()) return false;
        if (t_[i_] == ',') { ++i_; continue; }
        if (t_[i_] == '}') return ++i_, true;
        return false;
      }
    }
    if (c == '[') {
      ++i_;
      v.kind = JValue::Arr;
      ws();
      if (i_ < t_.size() && t_[i_] == ']') return ++i_, true;
      for (;;) {
        v.a.emplace_back();
        if (v.a.size() > 64 || !value(v.a.back(), depth + 1)) return false;
        ws();
        if (i_ >= t_.size()) return false;
        if (t_[i_] == ',') { ++i_; continue; }
        if (t_[i_] == ']') return ++i_, true;
        return false;
      }
    }
    if (c == '"') {
      v.kind = JValue::Str;
      return str(v.s);
    }
    if (lit("true")) return v.kind = JValue::Bool, v.b = true, true;
    if (lit("false")) return v.kind = JValue::Bool, v.b = false, true;
    if (lit("null")) return v.kind = JValue::Null, true;
    size_t start = i_;
    while (i_ < t_.size() && (std::isdigit(uint8_t(t_[i_])) || t_[i_] == '-' || t_[i_] == '+' || t_[i_] == '.' ||
                              t_[i_] == 'e' || t_[i_] == 'E'))
      ++i_;
    if (start == i_) return false;
    std::string num(t_.substr(start, i_ - start));
    char* end = nullptr;
    v.kind = JValue::Num;
    v.n = std::strtod(num.c_str(), &end);
    return end && *end == '\0';
  }
  std::string_view t_;
  size_t i_ = 0;
};

bool base64Decode(const std::string& in, std::string& out) {
  auto val = [](char c) -> int {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
  };
  out.clear();
  uint32_t acc = 0;
  int bits = 0;
  size_t pad = 0;
  for (char c : in) {
    if (c == '=') {
      ++pad;
      continue;
    }
    if (pad) return false;
    int v = val(c);
    if (v < 0) return false;
    acc = acc << 6 | uint32_t(v);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push_back(char(acc >> bits & 0xFF));
    }
  }
  return (in.size() % 4) == 0 && pad <= 2;
}

uint32_t crc32(std::string_view d) {
  uint32_t crc = 0xFFFFFFFFu;
  for (char ch : d) {
    crc ^= uint8_t(ch);
    for (int k = 0; k < 8; ++k) crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
  }
  return ~crc;
}

}  // namespace

bool parseCrossPointWifi(std::string_view json, const uint8_t mac[6], std::vector<WifiCred>& out) {
  out.clear();
  JValue root;
  if (!Parser(json).parse(root) || root.kind != JValue::Obj) return false;
  std::string last;
  if (const JValue* l = root.get("lastConnectedSsid")) last = l->s;
  const JValue* arr = root.get("credentials");
  if (!arr || arr->kind != JValue::Arr) return true;
  for (const JValue& e : arr->a) {
    if (e.kind != JValue::Obj) continue;
    WifiCred c;
    if (const JValue* s = e.get("ssid")) c.ssid = s->s;
    if (c.ssid.empty()) continue;
    const JValue* obf = e.get("password_obf");
    bool ok = false;
    if (obf && obf->kind == JValue::Str && !obf->s.empty() && base64Decode(obf->s, c.password)) {
      for (size_t i = 0; i < c.password.size(); ++i) c.password[i] = char(c.password[i] ^ mac[i % 6]);
      ok = true;
    }
    if (!ok) {
      const JValue* plain = e.get("password");  // legacy plaintext
      c.password = plain && plain->kind == JValue::Str ? plain->s : std::string();
    }
    const JValue* len = e.get("password_len");
    const JValue* crc = e.get("password_crc32");
    if (len && len->kind == JValue::Num && size_t(len->n) != c.password.size()) continue;  // damaged
    if (crc && crc->kind == JValue::Num && uint32_t(crc->n) != crc32(c.password)) continue;
    if (c.password.size() > 64) continue;
    if (c.ssid == last) out.insert(out.begin(), std::move(c));
    else out.push_back(std::move(c));
  }
  return true;
}

}  // namespace tgapp
