// CrossPoint wifi.json decoding (format of src/WifiCredentialStore.cpp).
#include <string>

#include "tgapp/crosspoint_wifi.h"
#include "test.h"

using namespace tgapp;

namespace {
const uint8_t kMac[6] = {0x24, 0x6f, 0x28, 0xa1, 0xb2, 0xc3};

std::string b64(const std::string& in) {
  static const char* t = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string o;
  size_t i = 0;
  for (; i + 2 < in.size(); i += 3) {
    uint32_t v = uint8_t(in[i]) << 16 | uint8_t(in[i + 1]) << 8 | uint8_t(in[i + 2]);
    for (int k = 18; k >= 0; k -= 6) o.push_back(t[v >> k & 63]);
  }
  if (i + 1 == in.size()) {
    uint32_t v = uint8_t(in[i]) << 16;
    o += {t[v >> 18 & 63], t[v >> 12 & 63], '=', '='};
  } else if (i + 2 == in.size()) {
    uint32_t v = uint8_t(in[i]) << 16 | uint8_t(in[i + 1]) << 8;
    o += {t[v >> 18 & 63], t[v >> 12 & 63], t[v >> 6 & 63], '='};
  }
  return o;
}

std::string obf(const std::string& p) {
  std::string x = p;
  for (size_t i = 0; i < x.size(); ++i) x[i] = char(x[i] ^ kMac[i % 6]);
  return b64(x);
}

uint32_t crc32(const std::string& d) {
  uint32_t crc = 0xFFFFFFFFu;
  for (char ch : d) {
    crc ^= uint8_t(ch);
    for (int k = 0; k < 8; ++k) crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
  }
  return ~crc;
}
}  // namespace

TEST(crosspoint_wifi_decode) {
  std::string pw1 = "секрет-пароль1", pw2 = "home pass \"q\"";
  std::string json = "{\n \"lastConnectedSsid\": \"Дом\\u00e9\",\n \"credentials\": [\n"
                     "  {\"ssid\": \"Работа\", \"password_obf\": \"" + obf(pw2) + "\", \"password_len\": " +
                     std::to_string(pw2.size()) + ", \"password_crc32\": " + std::to_string(crc32(pw2)) + "},\n"
                     "  {\"ssid\": \"Домé\", \"password_obf\": \"" + obf(pw1) + "\", \"password_len\": " +
                     std::to_string(pw1.size()) + "},\n"
                     "  {\"ssid\": \"Broken\", \"password_obf\": \"" + obf("abc") + "\", \"password_len\": 4},\n"
                     "  {\"ssid\": \"Legacy\", \"password\": \"plain\"},\n"
                     "  {\"ssid\": \"Open\", \"password_obf\": \"\"}\n ]\n}";
  std::vector<WifiCred> out;
  REQUIRE(parseCrossPointWifi(json, kMac, out));
  REQUIRE(out.size() == 4);
  CHECK_EQ(out[0].ssid, std::string("Домé"));  // last connected first
  CHECK_EQ(out[0].password, pw1);
  CHECK_EQ(out[1].ssid, std::string("Работа"));
  CHECK_EQ(out[1].password, pw2);
  CHECK_EQ(out[2].password, std::string("plain"));
  CHECK_EQ(out[3].ssid, std::string("Open"));
  CHECK(out[3].password.empty());
}

TEST(crosspoint_wifi_malformed) {
  std::vector<WifiCred> out;
  CHECK(!parseCrossPointWifi("{\"credentials\": [", kMac, out));
  CHECK(!parseCrossPointWifi("", kMac, out));
  CHECK(!parseCrossPointWifi("{\"a\": \"\\ud800\"}", kMac, out));
  CHECK(parseCrossPointWifi("{}", kMac, out));
  CHECK(out.empty());
  std::string deep(100, '[');
  CHECK(!parseCrossPointWifi(deep, kMac, out));
}

TEST_MAIN()
