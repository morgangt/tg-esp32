// Reads the Wi-Fi networks CrossPoint saved on the card (/.crosspoint/wifi.json,
// stage 0 item T0.4). Passwords there are XORed with the device's default
// eFuse MAC and base64 encoded, with optional length and CRC-32 checks; the
// Telegram app runs on the same device, so it can decode them.
#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace tgapp {

struct WifiCred {
  std::string ssid;
  std::string password;  // secret: never log
};

// Networks in connection order: the last connected one first. Returns false
// if the JSON is malformed. Entries with damaged passwords are skipped.
bool parseCrossPointWifi(std::string_view json, const uint8_t mac[6], std::vector<WifiCred>& out);

}  // namespace tgapp
