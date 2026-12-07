// Integration tests of TgClient against the fake server (spec section 8).
#include <unistd.h>

#include <algorithm>
#include <set>

#include "fake_server.h"
#include "test.h"

using namespace tgr;

namespace {

std::string freshDir(const char* name) {
  std::string d = std::string("/tmp/tgr-it-") + name + "-" + std::to_string(::getpid());
  (void)!std::system(("rm -rf " + d + " " + d + ".nvs*").c_str());
  return d;
}

struct Bench {
  std::string dir;
  LinuxPort port;
  explicit Bench(const char* name) : dir(freshDir(name)), port(dir, dir + ".nvs") {}
  ~Bench() { (void)!std::system(("rm -rf " + dir + " " + dir + ".nvs*").c_str()); }
};

// Full QR login; answers prompts. Returns selfId or 0.
int64_t login(TgClient& c, FakeServer& srv, const char* password = nullptr, bool viaStdinScan = false) {
  Accepted a = c.beginQrLogin();
  if (!a.ok()) return 0;
  Event e;
  if (!waitFor(c, EventType::QrChanged, e)) return 0;
  if (e.url.rfind("tg://login?token=", 0) != 0) return 0;
  if (viaStdinScan) srv.command("scan");
  for (int step = 0; step < 10; ++step) {
    Event ev;
    auto until = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    bool got = false;
    while (!got && std::chrono::steady_clock::now() < until) {
      if (c.nextEvent(ev)) got = true;
      else std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    if (!got) return 0;
    switch (ev.type) {
      case EventType::QrChanged:
      case EventType::PasswordChecking:
        break;
      case EventType::PasswordNeeded:
        if (!password) return 0;
        c.submitPassword(ev.op, SecretBuffer(std::string(password)));
        break;
      case EventType::AccountConfirmationRequired:
        c.confirmAccount(ev.op);
        break;
      case EventType::Ready:
        return ev.selfId;
      default:
        std::fprintf(stderr, "  unexpected %s (%s)\n", eventName(ev.type), errorName(ev.error.code));
        return 0;
    }
  }
  return 0;
}

std::unique_ptr<TgClient> restore(Bench& b, const Config& cfg, Event& out) {
  auto c = TgClient::create(cfg, b.port);
  c->restoreSession();
  for (;;) {
    Event e;
    if (!waitFor(*c, EventType::Ready, e, 20000, nullptr)) {
      out = Event();
      return c;
    }
    out = std::move(e);
    return c;
  }
}

// Waits for the final event of `op` (Ready / PageReady / OperationFailed / ...).
Event finalOf(TgClient& c, OpId op, int timeoutMs = 30000) {
  auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
  while (std::chrono::steady_clock::now() < until) {
    Event e;
    while (c.nextEvent(e)) {
      if (e.op != op) continue;
      switch (e.type) {
        case EventType::Ready:
        case EventType::Cancelled:
        case EventType::PageReady:
        case EventType::Suspended:
        case EventType::LoggedOut:
        case EventType::Forgotten:
        case EventType::OperationFailed:
          return e;
        default:
          break;
      }
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  return Event();
}

}  // namespace

TEST(qr_login_restore_and_read) {
  FakeServer srv(R"({"scan_after": 0.3})");
  REQUIRE(srv.ok());
  Bench b("login");
  Config cfg = srv.config();
  {
    auto c = TgClient::create(cfg, b.port);
    REQUIRE(c);
    CHECK_EQ(login(*c, srv), int64_t(777000111));
  }
  // A3: restart restores without confirmation.
  Event ready;
  auto c = restore(b, cfg, ready);
  REQUIRE(ready.type == EventType::Ready);
  CHECK_EQ(ready.selfId, int64_t(777000111));
  CHECK_EQ(ready.name, std::string("Ридер Тестов"));
  CHECK_EQ(ready.usernameOrId, std::string("@reader_test"));
  Accepted a = c->getDialogs(0, Cursor(), 20);
  REQUIRE(a.ok());
  Event pg = finalOf(*c, a.op);
  REQUIRE(pg.type == EventType::PageReady);
  CHECK_EQ(pg.page.size(), size_t(20));
  CHECK(!pg.page.endOfList());
  CHECK(pg.page.dialog(0).pinned);
}

TEST(qr_expiry_coalescing_then_login) {
  // A1: token expires before the scan, QR changes; at most one QrChanged queued.
  FakeServer srv(R"({"token_ttl": 1, "scan_after": 2.6})");
  REQUIRE(srv.ok());
  Bench b("expiry");
  auto c = TgClient::create(srv.config(), b.port);
  REQUIRE(c->beginQrLogin().ok());
  std::this_thread::sleep_for(std::chrono::milliseconds(2300));
  int qr = 0;
  Event e;
  while (c->nextEvent(e)) qr += e.type == EventType::QrChanged;
  CHECK_EQ(qr, 1);  // several refreshes happened, coalesced into one event
  Event conf;
  REQUIRE(waitFor(*c, EventType::AccountConfirmationRequired, conf));
  c->confirmAccount(conf.op);
  Event ready;
  REQUIRE(waitFor(*c, EventType::Ready, ready));
}

TEST(migrate_dc_and_2fa_wrong_then_right) {
  // A2: account on DC4 with a cloud password.
  FakeServer srv(R"({"scan_after": 0.2, "account_dc": 4, "twofa": "секрет"})");
  REQUIRE(srv.ok());
  Bench b("2fa");
  auto c = TgClient::create(srv.config(), b.port);
  REQUIRE(c->beginQrLogin().ok());
  Event need;
  REQUIRE(waitFor(*c, EventType::PasswordNeeded, need));
  CHECK_EQ(need.hint, std::string("подсказка"));
  CHECK_EQ(need.attempt, 1);
  CHECK(c->submitPassword(need.op, SecretBuffer(std::string("неверно"))).ok());
  CHECK_EQ(c->submitPassword(need.op, SecretBuffer(std::string("x"))).code, ErrorCode::InvalidState);
  Event checking;
  REQUIRE(waitFor(*c, EventType::PasswordChecking, checking));
  Event again;
  REQUIRE(waitFor(*c, EventType::PasswordNeeded, again, 60000));
  CHECK_EQ(again.attempt, 2);
  CHECK(again.lastError == ErrorCode::PasswordInvalid);
  c->submitPassword(again.op, SecretBuffer(std::string("секрет")));
  Event conf;
  REQUIRE(waitFor(*c, EventType::AccountConfirmationRequired, conf, 60000));
  c->confirmAccount(conf.op);
  Event ready;
  REQUIRE(waitFor(*c, EventType::Ready, ready));
  std::string calls = srv.calls();
  CHECK(calls.find("[4, \"auth.importLoginToken\"]") != std::string::npos);
  CHECK(calls.find("[4, \"auth.checkPassword\"]") != std::string::npos);
}

TEST(cancel_before_and_after_server_auth) {
  FakeServer srv(R"({"scan_after": 0.2, "twofa": "pw"})");
  REQUIRE(srv.ok());
  {
    Bench b("cancel1");
    auto c = TgClient::create(srv.config(), b.port);
    Accepted a = c->beginQrLogin();
    Event need;
    REQUIRE(waitFor(*c, EventType::PasswordNeeded, need));
    CHECK_EQ(c->cancel(a.op), ErrorCode::Ok);
    Event fin = finalOf(*c, a.op);
    CHECK(fin.type == EventType::Cancelled);
    CHECK(fin.serverAuth == ServerAuth::None);
    CHECK_EQ(c->cancel(a.op), ErrorCode::AlreadyFinished);
    CHECK_EQ(c->cancel(9999), ErrorCode::UnknownOperation);
  }
  {
    Bench b("cancel2");
    auto c = TgClient::create(srv.config(), b.port);
    Accepted a = c->beginQrLogin();
    Event need;
    REQUIRE(waitFor(*c, EventType::PasswordNeeded, need));
    c->submitPassword(need.op, SecretBuffer(std::string("pw")));
    Event conf;
    REQUIRE(waitFor(*c, EventType::AccountConfirmationRequired, conf, 60000));
    CHECK_EQ(c->cancel(a.op), ErrorCode::Ok);
    Event fin = finalOf(*c, a.op);
    CHECK(fin.type == EventType::Cancelled);
    CHECK(fin.serverAuth == ServerAuth::Terminated);
    c.reset();
    auto c2 = TgClient::create(srv.config(), b.port);
    Accepted r = c2->restoreSession();
    Event res = finalOf(*c2, r.op);
    CHECK(res.type == EventType::OperationFailed);
    CHECK_EQ(res.error.code, ErrorCode::NoSession);
  }
}

TEST(storage_checked_before_qr) {
  FakeServer srv(R"({"scan_after": 0.2})");
  REQUIRE(srv.ok());
  Bench b("nostorage");
  b.port.setStorage({false, StorageReason::UsbMode});
  auto c = TgClient::create(srv.config(), b.port);
  CHECK(c->beginQrLogin().ok());
  std::vector<Event> others;
  Event fin;
  REQUIRE(waitFor(*c, EventType::OperationFailed, fin, 10000, &others));
  CHECK_EQ(fin.error.code, ErrorCode::StorageUnavailable);
  CHECK(fin.error.storage == StorageReason::UsbMode);
  for (auto& e : others) CHECK(e.type != EventType::QrChanged);
}

TEST(revocation_and_logout_and_forget) {
  FakeServer srv(R"({"scan_after": 0.2})");
  REQUIRE(srv.ok());
  Config cfg = srv.config();
  {
    Bench b("revoke");
    {
      auto c = TgClient::create(cfg, b.port);
      REQUIRE(login(*c, srv) != 0);
    }
    srv.command("revoke");
    auto c = TgClient::create(cfg, b.port);
    Event fin = finalOf(*c, c->restoreSession().op);
    CHECK(fin.type == EventType::OperationFailed);
    CHECK_EQ(fin.error.code, ErrorCode::SessionRevoked);
    fin = finalOf(*c, c->restoreSession().op);
    CHECK_EQ(fin.error.code, ErrorCode::NoSession);  // record was wiped
  }
  {
    Bench b("logout");
    auto c = TgClient::create(cfg, b.port);
    REQUIRE(login(*c, srv) != 0);
    Event fin = finalOf(*c, c->logOut().op);
    CHECK(fin.type == EventType::LoggedOut);
    CHECK_EQ(c->getDialogs(0, Cursor(), 20).code, ErrorCode::InvalidState);
    fin = finalOf(*c, c->restoreSession().op);
    CHECK_EQ(fin.error.code, ErrorCode::NoSession);
  }
  {
    // forgetLocal works without network and without the card.
    Bench b("forget");
    {
      auto c = TgClient::create(cfg, b.port);
      REQUIRE(login(*c, srv) != 0);
    }
    b.port.setNetworkAvailable(false);
    b.port.setStorage({false, StorageReason::NotMounted});
    auto c = TgClient::create(cfg, b.port);
    Event fin = finalOf(*c, c->forgetLocal().op);
    CHECK(fin.type == EventType::Forgotten);
    b.port.setStorage({true, StorageReason::None});
    b.port.setNetworkAvailable(true);
    fin = finalOf(*c, c->restoreSession().op);
    CHECK_EQ(fin.error.code, ErrorCode::NoSession);
  }
}

TEST(restore_without_network_keeps_record) {
  FakeServer srv(R"({"scan_after": 0.2})");
  REQUIRE(srv.ok());
  Bench b("nonet");
  Config cfg = srv.config();
  {
    auto c = TgClient::create(cfg, b.port);
    REQUIRE(login(*c, srv) != 0);
  }
  b.port.setNetworkAvailable(false);
  {
    auto c = TgClient::create(cfg, b.port);
    Event fin = finalOf(*c, c->restoreSession().op);
    CHECK_EQ(fin.error.code, ErrorCode::NetworkUnavailable);
  }
  b.port.setNetworkAvailable(true);
  Event ready;
  auto c = restore(b, cfg, ready);
  CHECK(ready.type == EventType::Ready);
}

// ---------------------------------------------------------------- reading

struct Session {
  FakeServer srv;
  Bench bench;
  std::unique_ptr<TgClient> c;
  Session(const char* scenario, const char* name, Config* override = nullptr) : srv(scenario), bench(name) {
    if (!srv.ok()) return;
    Config cfg = override ? *override : srv.config();
    if (override) {
      Config base = srv.config();
      cfg.bootstrapDcs = base.bootstrapDcs;
      cfg.rsaKeys = base.rsaKeys;
      cfg.apiId = base.apiId;
      cfg.apiHash = base.apiHash;
    }
    c = TgClient::create(cfg, bench.port);
    if (login(*c, srv) == 0) c.reset();
  }
  Event page(Accepted a) {
    if (!a.ok()) {
      std::fprintf(stderr, "  refused: %s\n", errorName(a.code));
      return Event();
    }
    Event e = finalOf(*c, a.op);
    if (e.type == EventType::OperationFailed)
      std::fprintf(stderr, "  op failed: %s\n", errorName(e.error.code));
    return e;
  }
};

TEST(dialogs_all_once_pinned_once_archive) {
  // A4
  Session s(R"({"scan_after": 0.2})", "dialogs");
  REQUIRE(s.c);
  std::set<std::pair<int, int64_t>> seen;
  int pinnedRows = 0, pages = 0;
  Cursor cur;
  for (;;) {
    Event e = s.page(s.c->getDialogs(0, cur, 20));
    REQUIRE(e.type == EventType::PageReady);
    ++pages;
    for (size_t i = 0; i < e.page.size(); ++i) {
      const Dialog& d = e.page.dialog(i);
      CHECK(seen.insert({int(d.peer.type), d.peer.id}).second);
      pinnedRows += d.pinned;
      CHECK(!d.title.empty());
    }
    if (e.page.endOfList()) break;
    cur = e.page.next();
    REQUIRE(pages < 20);
  }
  CHECK_EQ(seen.size(), size_t(110 + 1 + 1 + 3));
  CHECK_EQ(pinnedRows, 4);
  // Preview of an expiring media / bot / group kinds.
  Event first = s.page(s.c->getDialogs(1, Cursor(), 50));
  REQUIRE(first.type == EventType::PageReady);
  CHECK_EQ(first.page.size(), size_t(5));
  CHECK(first.page.endOfList());
  // Old cursors are stale after a new first page (folder switch).
  CHECK_EQ(s.c->getDialogs(0, cur, 20).code, ErrorCode::StaleHandle);
}

TEST(history_pages_model_entities) {
  // A5, A6, A11
  Session s(R"({"scan_after": 0.2})", "history");
  REQUIRE(s.c);
  Event d = s.page(s.c->getDialogs(0, Cursor(), 50));
  REQUIRE(d.type == EventType::PageReady);
  d.page.release();
  PeerKey chat{PeerType::User, 1000};
  std::vector<int32_t> ids;
  Cursor cur;
  const Message* newest = nullptr;
  std::vector<Page> keep;
  for (int i = 0; i < 5; ++i) {
    Event e = s.page(s.c->getHistory(chat, cur, 20));
    REQUIRE(e.type == EventType::PageReady);
    for (size_t k = 0; k < e.page.size(); ++k) ids.push_back(e.page.message(k).id);
    if (i == 0) {
      const Page& p = e.page;
      newest = &p.message(0);
      CHECK_EQ(newest->id, 50);
      CHECK_EQ(newest->text.view(), std::string_view("А😀Б жирный"));
      CHECK(newest->textHidden == false);
      REQUIRE(newest->entityCount == 2);  // italic inside the surrogate pair dropped
      CHECK(newest->entities[0].type == EntityType::Bold);
      CHECK_EQ(newest->entities[0].offset, 6u);
      CHECK_EQ(newest->entities[0].length, 2u);
      CHECK(newest->entities[1].type == EntityType::Spoiler);
      CHECK_EQ(newest->text.view().substr(newest->entities[1].offset, newest->entities[1].length),
               std::string_view("жирный"));
      const Message& fwd = p.message(1);
      CHECK(fwd.isForward);
      CHECK_EQ(fwd.forwardFrom.view(), std::string_view("Скрытый Иван"));
      const Message& rep = p.message(2);
      CHECK(rep.hasReply);
      CHECK_EQ(rep.replyToId, 47);
      CHECK_EQ(rep.replyQuote.view(), std::string_view("цитата"));
      CHECK(p.message(3).media == MediaType::Expiring);
      CHECK(p.message(4).media == MediaType::Voice);
      CHECK_EQ(p.message(4).text.view(), std::string_view("подпись"));
      CHECK(p.message(5).ttlPeriod == 3600 && p.message(5).expiresAt > 0);
      CHECK_EQ(p.message(6).id, 43);  // 44 expired (auto-delete) and hidden
      CHECK(p.message(6).service);
      bool sawService = false, sawPoll = false;
      for (size_t k = 0; k < p.size(); ++k) {
        if (p.message(k).service) {
          sawService = true;
          CHECK_EQ(p.message(k).serviceText.view(), std::string_view("Сообщение закреплено"));
        }
        if (p.message(k).media == MediaType::Poll) {
          sawPoll = true;
          CHECK_EQ(p.message(k).mediaTitle.view(), std::string_view("Как дела?"));
        }
        CHECK(p.message(k).sender.present);
      }
      CHECK(sawService);
      CHECK(sawPoll);
    }
    bool end = e.page.endOfList();
    cur = e.page.next();
    if (keep.size() < 1) keep.push_back(std::move(e.page));
    if (end) break;
  }
  // No duplicates, no gaps (except the expired auto-delete message 44).
  std::vector<int32_t> expect;
  for (int32_t id = 50; id >= 1; --id)
    if (id != 44) expect.push_back(id);
  CHECK(ids == expect);
}

TEST(channels_groups_access_denied) {
  Session s(R"({"scan_after": 0.2})", "channels");
  REQUIRE(s.c);
  REQUIRE(s.page(s.c->getDialogs(0, Cursor(), 50)).type == EventType::PageReady);
  Event ch = s.page(s.c->getHistory({PeerType::Channel, 500}, Cursor(), 20));
  REQUIRE(ch.type == EventType::PageReady);
  CHECK_EQ(ch.page.size(), size_t(20));
  CHECK_EQ(ch.page.message(0).postAuthor.view(), std::string_view("Автор"));
  CHECK_EQ(ch.page.message(0).sender.name.view(), std::string_view("Канал"));
  Event ch2 = s.page(s.c->getHistory({PeerType::Channel, 500}, ch.page.next(), 20));
  REQUIRE(ch2.type == EventType::PageReady);
  CHECK_EQ(ch2.page.size(), size_t(10));
  CHECK(ch2.page.endOfList());
  ch = Event();
  ch2 = Event();
  Event grp = s.page(s.c->getHistory({PeerType::Chat, 300}, Cursor(), 20));
  REQUIRE(grp.type == EventType::PageReady);
  CHECK_EQ(grp.page.message(0).sender.name.view(), std::string_view("Мин"));
  grp = Event();
  Event priv = s.page(s.c->getHistory({PeerType::Channel, 600}, Cursor(), 20));
  CHECK(priv.type == EventType::OperationFailed);
  CHECK_EQ(priv.error.code, ErrorCode::AccessDenied);
  // Not logged out.
  CHECK(s.page(s.c->getDialogs(0, Cursor(), 5)).type == EventType::PageReady);
  // Unknown peer.
  Event unk = s.page(s.c->getHistory({PeerType::Channel, 999}, Cursor(), 20));
  CHECK_EQ(unk.error.code, ErrorCode::PeerUnavailable);
}

TEST(busy_with_two_pages_and_suspend) {
  // C1, C2
  Session s(R"({"scan_after": 0.2})", "busy");
  REQUIRE(s.c);
  Event p1 = s.page(s.c->getDialogs(0, Cursor(), 5));
  Event p2 = s.page(s.c->getDialogs(1, Cursor(), 5));
  REQUIRE(p1.type == EventType::PageReady && p2.type == EventType::PageReady);
  CHECK_EQ(s.c->getDialogs(0, Cursor(), 5).code, ErrorCode::Busy);
  uint32_t h1 = p1.page.handle();
  p2.page.release();
  Accepted a = s.c->getHistory({PeerType::User, 1000}, Cursor(), 20);
  REQUIRE(a.ok());
  Accepted sus = s.c->suspend();
  REQUIRE(sus.ok());
  std::vector<Event> evs;
  Event fin;
  REQUIRE(waitFor(*s.c, EventType::Suspended, fin, 10000, &evs));
  int outcomes = 0;
  bool invalidated = false;
  for (auto& e : evs) {
    if (e.op == a.op) ++outcomes;
    if (e.type == EventType::PageInvalidated && e.pageHandle == h1) invalidated = true;
  }
  CHECK_EQ(outcomes, 1);
  CHECK(invalidated);
  CHECK(!p1.page.valid());
  CHECK_EQ(s.c->getDialogs(0, Cursor(), 5).code, ErrorCode::InvalidState);
}

TEST(flood_wait_bad_salt_and_large_frames) {
  // A8, C3
  {
    Session s(R"({"scan_after": 0.2, "flood_dialogs": 7, "bad_salt_first": true})", "flood");
    REQUIRE(s.c);
    Event e = s.page(s.c->getDialogs(0, Cursor(), 20));
    CHECK(e.type == EventType::OperationFailed);
    CHECK_EQ(e.error.code, ErrorCode::FloodWait);
    CHECK_EQ(e.error.retryAfter, 7);
  }
  {
    Config cfg;
    cfg.maxFrameBytes = 64 * 1024;
    Session s(R"({"scan_after": 0.2, "big_history": true, "gzip": false})", "big", &cfg);
    REQUIRE(s.c);
    REQUIRE(s.page(s.c->getDialogs(0, Cursor(), 50)).type == EventType::PageReady);
    Event e = s.page(s.c->getHistory({PeerType::User, 1000}, Cursor(), 20));
    REQUIRE(e.type == EventType::PageReady);
    // 20 -> 13 -> 7 messages fit the 64 KiB frame; one of them is an expired
    // auto-delete message and is hidden.
    CHECK_EQ(e.page.size(), size_t(6));
    CHECK(!e.page.endOfList());
  }
}

TEST(late_answer_after_cancel_and_cleanup) {
  // A8 (late answer), A9 (no leftovers after destruction)
  FakeServer srv(R"({"scan_after": 0.2})");
  REQUIRE(srv.ok());
  Bench b("cleanup");
  size_t baseline = b.port.liveAllocations.load();
  {
    auto c = TgClient::create(srv.config(), b.port);
    REQUIRE(login(*c, srv) != 0);
    REQUIRE(finalOf(*c, c->getDialogs(0, Cursor(), 50).op).type == EventType::PageReady);
    Accepted a = c->getHistory({PeerType::User, 1000}, Cursor(), 20);
    c->cancel(a.op);
    Event f = finalOf(*c, a.op);
    CHECK(f.type == EventType::OperationFailed || f.type == EventType::PageReady);
    Event g = finalOf(*c, c->getHistory({PeerType::User, 1001}, Cursor(), 20).op);
    REQUIRE(g.type == EventType::PageReady);
    CHECK_EQ(g.page.size(), size_t(3));
    CHECK_EQ(g.page.message(0).text.view(), std::string_view("Сообщение 3 в чате 1"));
  }
  CHECK_EQ(b.port.sockets.load(), size_t(0));
  CHECK_EQ(b.port.liveAllocations.load(), baseline);
}

TEST_MAIN()
