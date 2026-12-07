// Linux CLI demo of the reader: QR login in the terminal (with 2FA), dialog
// list and history. Uses your own api_id/api_hash from the environment:
//   TGR_API_ID=... TGR_API_HASH=... tgr_cli [--test] [--dir DIR]
// The session is stored encrypted in DIR (default ~/.local/share/tgr-cli).
// Nothing secret is printed except the QR itself, which is the point.
#include <termios.h>
#include <unistd.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

#include "qrcode/qrcode.h"
#include "tgreader/client.h"
#include "tgreader/linux_port.h"

using namespace tgr;

namespace {

void printQr(const std::string& url) {
  qr::Code c;
  if (!c.encode(reinterpret_cast<const uint8_t*>(url.data()), url.size(), qr::Ecc::Low)) {
    std::printf("(QR encode failed)\n");
    return;
  }
  // Two modules per character row using half blocks; light background.
  const int q = 2;
  for (int y = -q; y < c.size() + q; y += 2) {
    std::string line;
    for (int x = -q; x < c.size() + q; ++x) {
      bool top = c.module(x, y), bottom = c.module(x, y + 1);
      if (top && bottom) line += " ";
      else if (top) line += "\xE2\x96\x84";     // lower half: light below
      else if (bottom) line += "\xE2\x96\x80";  // upper half: light above
      else line += "\xE2\x96\x88";              // full block: light
    }
    std::printf("%s\n", line.c_str());
  }
}

std::string readSecret(const char* prompt) {
  std::printf("%s", prompt);
  std::fflush(stdout);
  termios old{};
  bool tty = tcgetattr(STDIN_FILENO, &old) == 0;
  if (tty) {
    termios t = old;
    t.c_lflag &= ~tcflag_t(ECHO);
    tcsetattr(STDIN_FILENO, TCSANOW, &t);
  }
  std::string s;
  std::getline(std::cin, s);
  if (tty) tcsetattr(STDIN_FILENO, TCSANOW, &old);
  std::printf("\n");
  return s;
}

std::string readLine(const char* prompt) {
  std::printf("%s", prompt);
  std::fflush(stdout);
  std::string s;
  if (!std::getline(std::cin, s)) return "q";
  return s;
}

Event waitFinal(TgClient& c, OpId op, bool interactive);

void handleInteractive(TgClient& c, Event& e) {
  switch (e.type) {
    case EventType::QrChanged:
      std::printf("\nScan with Telegram (Settings > Devices > Link Desktop Device), expires in %d s:\n\n",
                  e.expiresIn);
      printQr(e.url);
      break;
    case EventType::PasswordNeeded: {
      if (e.attempt > 1) std::printf("Wrong password.\n");
      std::string hint = e.hint.empty() ? "" : " (hint: " + e.hint + ")";
      std::string pw = readSecret(("Two-step verification password" + hint + ": ").c_str());
      SecretBuffer sb(pw);
      std::fill(pw.begin(), pw.end(), '\0');
      c.submitPassword(e.op, std::move(sb));
      break;
    }
    case EventType::PasswordChecking:
      std::printf("Checking password...\n");
      break;
    case EventType::AccountConfirmationRequired: {
      std::string a = readLine(("Log in as " + e.name + " (" + e.usernameOrId + ")? [y/N] ").c_str());
      if (a == "y" || a == "Y") c.confirmAccount(e.op);
      else c.cancel(e.op);
      break;
    }
    case EventType::SavePending: {
      std::string a = readLine(("Could not save the session (" + std::string(errorName(e.error.code)) +
                                "). Retry? [Y/n] ").c_str());
      if (a == "n" || a == "N") c.cancel(e.op);
      else c.retrySave(e.op);
      break;
    }
    default:
      break;
  }
}

bool isFinal(EventType t) {
  switch (t) {
    case EventType::Ready:
    case EventType::Cancelled:
    case EventType::PageReady:
    case EventType::Suspended:
    case EventType::LoggedOut:
    case EventType::Forgotten:
    case EventType::OperationFailed:
      return true;
    default:
      return false;
  }
}

Event waitFinal(TgClient& c, OpId op, bool interactive) {
  for (;;) {
    Event e;
    if (!c.nextEvent(e)) {
      std::this_thread::sleep_for(std::chrono::milliseconds(50));
      continue;
    }
    if (e.op != op) continue;
    if (isFinal(e.type)) return e;
    if (interactive) handleInteractive(c, e);
  }
}

const char* kindTag(ChatKind k) {
  switch (k) {
    case ChatKind::Private: return "";
    case ChatKind::Bot: return "[bot] ";
    case ChatKind::Group: return "[group] ";
    case ChatKind::Supergroup: return "[group] ";
    case ChatKind::Channel: return "[channel] ";
    default: return "";
  }
}

std::string fmtTime(int32_t t) {
  char buf[32];
  time_t tt = t;
  std::strftime(buf, sizeof buf, "%d.%m %H:%M", std::localtime(&tt));
  return buf;
}

void showHistory(TgClient& c, const Dialog& d) {
  Cursor cur;
  for (;;) {
    Accepted a = c.getHistory(d.peer, cur, 15);
    if (!a.ok()) {
      std::printf("getHistory: %s\n", errorName(a.code));
      return;
    }
    Event e = waitFinal(c, a.op, false);
    if (e.type != EventType::PageReady) {
      std::printf("history failed: %s\n", errorName(e.error.code));
      return;
    }
    // Newest first from the server; print oldest first.
    for (size_t i = e.page.size(); i-- > 0;) {
      const Message& m = e.page.message(i);
      std::string who = m.out ? "me" : std::string(m.sender.name.view());
      std::printf("%s %s: ", fmtTime(m.date).c_str(), who.c_str());
      if (m.isForward) std::printf("[fwd %s] ", std::string(m.forwardFrom.view()).c_str());
      if (m.service) std::printf("* %s", std::string(m.serviceText.view()).c_str());
      else if (m.textHidden) std::printf("(hidden)");
      else std::printf("%s", std::string(m.text.view()).c_str());
      if (m.media != MediaType::None) std::printf(" [media %d]", int(m.media));
      std::printf("\n");
    }
    if (e.page.endOfList()) {
      std::printf("-- beginning of chat --\n");
      return;
    }
    cur = e.page.next();
    std::string a2 = readLine("[Enter] older, [b] back: ");
    if (a2 == "b" || a2 == "q") return;
  }
}

void browse(TgClient& c, int32_t folder) {
  Cursor cur;
  std::vector<Dialog> shown;
  std::vector<std::string> titles;
  Page keep;  // pages own their strings; keep the current one alive
  for (;;) {
    Accepted a = c.getDialogs(folder, cur, 20);
    if (!a.ok()) {
      std::printf("getDialogs: %s\n", errorName(a.code));
      return;
    }
    Event e = waitFinal(c, a.op, false);
    if (e.type != EventType::PageReady) {
      std::printf("dialogs failed: %s (retry after %d s)\n", errorName(e.error.code), e.error.retryAfter);
      return;
    }
    keep = std::move(e.page);
    shown.clear();
    for (size_t i = 0; i < keep.size(); ++i) {
      const Dialog& d = keep.dialog(i);
      shown.push_back(d);
      std::printf("%2zu. %s%s%s%s  %s\n", i + 1, d.pinned ? "* " : "", kindTag(d.kind),
                  std::string(d.title.view()).c_str(),
                  d.unreadCount ? (" (" + std::to_string(d.unreadCount) + ")").c_str() : "",
                  d.previewHidden ? "" : std::string(d.preview.view()).c_str());
    }
    bool end = keep.endOfList();
    for (;;) {
      std::string in = readLine(end ? "number to open, [a] archive, [q] quit: "
                                    : "number to open, [n] next page, [a] archive, [q] quit: ");
      if (in == "q") return;
      if (in == "a" && folder == 0) {
        browse(c, 1);
        continue;
      }
      if (in == "n" && !end) {
        cur = keep.next();
        break;
      }
      int n = std::atoi(in.c_str());
      if (n >= 1 && size_t(n) <= shown.size()) showHistory(c, shown[size_t(n - 1)]);
    }
  }
}

}  // namespace

int main(int argc, char** argv) {
  bool test = false;
  std::string dir;
  bool logout = false;
  for (int i = 1; i < argc; ++i) {
    if (!std::strcmp(argv[i], "--test")) test = true;
    else if (!std::strcmp(argv[i], "--logout")) logout = true;
    else if (!std::strcmp(argv[i], "--dir") && i + 1 < argc) dir = argv[++i];
    else {
      std::fprintf(stderr, "usage: TGR_API_ID=.. TGR_API_HASH=.. %s [--test] [--dir DIR] [--logout]\n", argv[0]);
      return 2;
    }
  }
  const char* id = std::getenv("TGR_API_ID");
  const char* hash = std::getenv("TGR_API_HASH");
  if (!id || !hash || !*id || !*hash) {
    std::fprintf(stderr, "Set TGR_API_ID and TGR_API_HASH (get them at my.telegram.org).\n");
    return 2;
  }
  if (dir.empty()) {
    const char* home = std::getenv("HOME");
    dir = std::string(home ? home : ".") + "/.local/share/tgr-cli";
  }
  (void)!std::system(("mkdir -p '" + dir + "'").c_str());
  LinuxPort port(dir + "/sd", dir + "/nvs");

  Config cfg;
  cfg.apiId = std::atoi(id);
  cfg.apiHash = hash;
  cfg.testDc = test;
  cfg.deviceModel = "tgreader CLI";
  cfg.systemVersion = "Linux";
  auto client = TgClient::create(cfg, port);
  if (!client) {
    std::fprintf(stderr, "client creation failed\n");
    return 1;
  }
  TgClient& c = *client;

  Event r = waitFinal(c, c.restoreSession().op, true);
  if (r.type != EventType::Ready) {
    if (r.error.code != ErrorCode::NoSession) {
      std::printf("restore failed: %s\n", errorName(r.error.code));
      if (r.error.code != ErrorCode::SessionRevoked) return 1;
    }
    if (logout) return 0;
    Accepted a = c.beginQrLogin();
    if (!a.ok()) {
      std::printf("beginQrLogin: %s\n", errorName(a.code));
      return 1;
    }
    r = waitFinal(c, a.op, true);
    if (r.type != EventType::Ready) {
      std::printf("login %s: %s\n", eventName(r.type), errorName(r.error.code));
      return 1;
    }
  }
  std::printf("\nLogged in as %s (%s)\n\n", r.name.c_str(), r.usernameOrId.c_str());
  if (logout) {
    Event e = waitFinal(c, c.logOut().op, false);
    std::printf("%s\n", eventName(e.type));
    return 0;
  }
  browse(c, 0);
  waitFinal(c, c.suspend().op, false);
  return 0;
}
