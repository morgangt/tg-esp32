#include "tgapp/app.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <ctime>

#include "qrcode/qrcode.h"

namespace tgapp {

using tgr::ErrorCode;
using tgr::Event;
using tgr::EventType;

namespace {

constexpr int kHeaderH = 46;
constexpr int kFooterH = 28;
constexpr int kMargin = 16;
constexpr int kRowH = 58;

// Password keyboard: four rows of ten characters per layout, then specials.
const char* const kLayouts[5][4] = {
    {"1234567890", "qwertyuiop", "asdfghjkl-", "zxcvbnm.,_"},
    {"!@#$%^&*()", "QWERTYUIOP", "ASDFGHJKL+", "ZXCVBNM?:="},
    {"~`'\"<>[]{}", "\\|/;€£¥§°№", "±×÷«»¿¡·•…", "         "},
    {"йцукенгшщз", "хъфывапрол", "джэячсмить", "бюё.,-_!?@"},
    {"ЙЦУКЕНГШЩЗ", "ХЪФЫВАПРОЛ", "ДЖЭЯЧСМИТЬ", "БЮЁ\"';:()#"},
};
constexpr int kLayoutCount = 5;
const char* const kLayoutNames[kLayoutCount] = {"abc", "ABC", "#+=", "абв", "АБВ"};

// i-th code point of a row as a string (rows are UTF-8).
std::string rowKey(const char* row, int i) {
  std::string_view s(row);
  size_t pos = 0;
  for (int k = 0; pos < s.size(); ++k) {
    size_t start = pos;
    nextCodepoint(s, pos);
    if (k == i) return std::string(s.substr(start, pos - start));
  }
  return " ";
}

std::string fmt(const std::string& pattern, int v) {
  char buf[160];
  std::snprintf(buf, sizeof buf, pattern.c_str(), v);
  return buf;
}

std::string kindMark(tgr::ChatKind k) {
  switch (k) {
    case tgr::ChatKind::Channel: return "\xE2\x96\xB6 ";  // ▶
    case tgr::ChatKind::Group:
    case tgr::ChatKind::Supergroup: return "\xE2\x97\x8F ";  // ●
    default: return "";
  }
}

}  // namespace

App::App(Platform& platform, tgr::TgClient& client, const tgr::Strings& libStrings, UiStrings ui)
    : p_(platform), c_(client), ls_(libStrings), ui_(std::move(ui)) {
  endLine_.text = ui_.endOfHistory;
}

App::~App() { wipePassword(); }

void App::wipePassword() {
  std::fill(pw_.begin(), pw_.end(), '\0');
  pw_.clear();
}

void App::start() {
  status_ = ui_.restoring;
  setScreen(Screen::Status);
  tgr::Accepted a = c_.restoreSession();
  if (a.ok()) {
    mainOp_ = a.op;
    pending_ = Pending::Restore;
  } else {
    beginLogin();
  }
}

void App::requestSleep() {
  if (exit_ == ExitReason::None) exit_ = ExitReason::Sleep;
}

void App::setScreen(Screen s, bool full) {
  screen_ = s;
  dirty_ = true;
  fullRefresh_ = fullRefresh_ || full;
}

bool App::step(uint32_t waitMs) {
  Event e;
  while (exit_ == ExitReason::None && c_.nextEvent(e)) handle(e);
  if (screen_ == Screen::Qr && qrExpiresAtMs_) {  // countdown in 10 s steps
    int left = int((qrExpiresAtMs_ > p_.nowMs() ? qrExpiresAtMs_ - p_.nowMs() : 0) / 1000);
    if (left / 10 != lastQrSecondsShown_ / 10) dirty_ = true;
  }
  if (dirty_ && exit_ == ExitReason::None) {
    render();
    p_.present(fullRefresh_);
    dirty_ = false;
    fullRefresh_ = false;
    if (!firstShown_) {
      firstShown_ = true;
      p_.firstScreenShown();
    }
  }
  if (exit_ != ExitReason::None) return false;
  Button b = p_.waitButton(waitMs);
  if (b != Button::None) onButton(b);
  return exit_ == ExitReason::None;
}

// ------------------------------------------------------------------ events

void App::handle(Event& e) {
  switch (e.type) {
    case EventType::QrChanged:
      qrUrl_ = e.url;  // secret: drawn, never logged
      std::fill(e.url.begin(), e.url.end(), '\0');
      qrExpiresAtMs_ = p_.nowMs() + uint64_t(std::max(0, e.expiresIn)) * 1000;
      lastQrSecondsShown_ = -1;
      setScreen(Screen::Qr);
      return;
    case EventType::PasswordNeeded:
      pwHint_ = e.hint;
      pwWrong_ = e.attempt > 1 || e.lastError == ErrorCode::PasswordInvalid;
      wipePassword();
      std::fill(qrUrl_.begin(), qrUrl_.end(), '\0');
      qrUrl_.clear();
      setScreen(Screen::Password);
      return;
    case EventType::PasswordChecking:
      setScreen(Screen::Checking);
      return;
    case EventType::AccountConfirmationRequired:
      confirmName_ = e.name;
      confirmUser_ = e.usernameOrId;
      std::fill(qrUrl_.begin(), qrUrl_.end(), '\0');
      qrUrl_.clear();
      setScreen(Screen::Confirm);
      return;
    case EventType::SavePending:
      msgTitle_ = ui_.saveFailed;
      msgBody_ = e.error.code == ErrorCode::StorageUnavailable ? ui_.storageMissing : tgr::errorName(e.error.code);
      setScreen(Screen::SavePending);
      return;
    case EventType::PageInvalidated:
    case EventType::None:
      return;
    default:
      break;
  }
  // Final events.
  if (e.op != mainOp_ && e.op != loginOp_) {
    if (e.type == EventType::PageReady) e.page.release();
    return;
  }
  Pending was = pending_;
  pending_ = Pending::None;
  retry_ = was;
  switch (e.type) {
    case EventType::Ready:
      loginOp_ = 0;
      std::fill(qrUrl_.begin(), qrUrl_.end(), '\0');
      qrUrl_.clear();
      tab_ = 0;
      loadDialogs(true);
      return;
    case EventType::Cancelled:
      loginOp_ = 0;
      showMessage(ui_.cancelled, "", Action::Login, Action::Exit);
      return;
    case EventType::PageReady:
      if (was == Pending::Dialogs) addDialogs(e.page);
      else if (was == Pending::History) addHistory(e.page);
      e.page.release();
      return;
    case EventType::LoggedOut:
      rows_.clear();
      showMessage(ui_.loggedOut, "", Action::Login, Action::Exit);
      return;
    case EventType::Forgotten:
      rows_.clear();
      showMessage(ui_.forgotten, ui_.forgetNote, Action::Login, Action::Exit);
      return;
    case EventType::Suspended:
      return;
    case EventType::OperationFailed: {
      const tgr::Error& err = e.error;
      if (was == Pending::Restore) {
        switch (err.code) {
          case ErrorCode::NoSession: beginLogin(); return;
          case ErrorCode::SessionRevoked: showMessage(ui_.revoked, "", Action::Login, Action::Exit); return;
          case ErrorCode::StorageForeign:
            showMessage(ui_.storageForeign, ui_.forget + "?", Action::ForgetAndLogin, Action::Exit);
            return;
          case ErrorCode::StorageCorrupt:
            showMessage(ui_.storageCorrupt, ui_.forget + "?", Action::ForgetAndLogin, Action::Exit);
            return;
          default: failed(err, Action::Retry); return;
        }
      }
      if (was == Pending::Login) {
        loginOp_ = 0;
        failed(err, Action::Login);
        return;
      }
      if (was == Pending::Dialogs) rowsLoading_ = false;
      if (was == Pending::History) histLoading_ = false;
      if (err.code == ErrorCode::SessionRevoked) {
        rows_.clear();
        showMessage(ui_.revoked, "", Action::Login, Action::Exit);
        return;
      }
      if (err.code == ErrorCode::AccessDenied || err.code == ErrorCode::PeerUnavailable) {
        showMessage(ui_.accessDenied, "", Action::None, Action::None);
        return;
      }
      failed(err, Action::Retry);
      return;
    }
    default:
      return;
  }
}

void App::failed(const tgr::Error& err, Action retry) {
  std::string body;
  switch (err.code) {
    case ErrorCode::NetworkUnavailable:
    case ErrorCode::DeadlineExceeded: body = ui_.noNetwork; break;
    case ErrorCode::FloodWait: body = fmt(ui_.floodWait, err.retryAfter); break;
    case ErrorCode::StorageUnavailable: body = ui_.storageMissing; break;
    default: body = tgr::errorName(err.code); break;
  }
  showMessage(ui_.errorTitle, body, retry, Action::Exit);
}

void App::showMessage(const std::string& title, const std::string& body, Action confirm, Action back) {
  msgTitle_ = title;
  msgBody_ = body;
  msgConfirm_ = confirm;
  msgBack_ = back;
  setScreen(Screen::Message);
}

void App::beginLogin() {
  wipePassword();
  rows_.clear();
  msgs_.clear();
  status_ = ui_.connecting;
  setScreen(Screen::Status);
  tgr::Accepted a = c_.beginQrLogin();
  if (!a.ok()) {
    tgr::Error e;
    e.code = a.code;
    failed(e, Action::Login);
    return;
  }
  loginOp_ = mainOp_ = a.op;
  pending_ = Pending::Login;
}

void App::runAction(Action a) {
  switch (a) {
    case Action::None:
      setScreen(msgs_.empty() ? Screen::List : Screen::History);
      return;
    case Action::Login: beginLogin(); return;
    case Action::Exit: exit_ = ExitReason::UserBack; return;
    case Action::Retry:
      switch (retry_) {
        case Pending::Dialogs:
          setScreen(Screen::List);
          loadDialogs(rows_.empty());
          return;
        case Pending::History:
          setScreen(Screen::History);
          loadHistory(msgs_.empty());
          return;
        default: {
          status_ = ui_.restoring;
          setScreen(Screen::Status);
          tgr::Accepted r = c_.restoreSession();
          if (r.ok()) {
            mainOp_ = r.op;
            pending_ = Pending::Restore;
          } else {
            beginLogin();
          }
          return;
        }
      }
    case Action::LogOut:
    case Action::Forget:
    case Action::ForgetAndLogin: {
      status_ = ui_.loading;
      setScreen(Screen::Status);
      tgr::Accepted r = a == Action::LogOut ? c_.logOut() : c_.forgetLocal();
      if (!r.ok()) {
        tgr::Error e;
        e.code = r.code;
        failed(e, Action::None);
        return;
      }
      mainOp_ = r.op;
      pending_ = a == Action::LogOut ? Pending::LogOut : Pending::Forget;
      return;
    }
  }
}

// ------------------------------------------------------------------ data

void App::loadDialogs(bool reset) {
  if (rowsLoading_ || tab_ == 2) return;
  if (reset) {
    rows_.clear();
    rowsNext_ = tgr::Cursor();
    rowsEnd_ = false;
    sel_ = top_ = 0;
  }
  if (rowsEnd_) return;
  tgr::Accepted a = c_.getDialogs(tab_ == 1 ? 1 : 0, rowsNext_, std::max(listRows() * 2, 14));
  if (!a.ok()) {
    retry_ = Pending::Dialogs;
    if (a.code != ErrorCode::Busy) {
      tgr::Error e;
      e.code = a.code;
      failed(e, Action::Retry);
    }
    return;
  }
  mainOp_ = a.op;
  pending_ = Pending::Dialogs;
  rowsLoading_ = true;
  setScreen(Screen::List, reset);
}

void App::addDialogs(const tgr::Page& p) {
  rowsLoading_ = false;
  for (size_t i = 0; i < p.size(); ++i) {
    const tgr::Dialog& d = p.dialog(i);
    DialogRow r;
    r.peer = d.peer;
    r.kind = d.kind;
    r.title = std::string(d.title.view());
    r.preview = d.previewHidden ? ls_.spoilerMask : std::string(d.preview.view());
    r.date = d.date;
    r.unread = d.unreadCount;
    r.pinned = d.pinned;
    rows_.push_back(std::move(r));
  }
  rowsEnd_ = p.endOfList();
  rowsNext_ = p.next();
  setScreen(Screen::List, false);
}

void App::openSelected() {
  if (sel_ < 0 || size_t(sel_) >= rows_.size()) return;
  histPeer_ = rows_[size_t(sel_)];
  loadHistory(true);
}

void App::loadHistory(bool reset) {
  if (histLoading_) return;
  if (reset) {
    msgs_.clear();
    histNext_ = tgr::Cursor();
    histEnd_ = false;
    histTopLine_ = 0;
    histStickBottom_ = true;
  }
  if (histEnd_) return;
  tgr::Accepted a = c_.getHistory(histPeer_.peer, histNext_, 20);
  if (!a.ok()) {
    retry_ = Pending::History;
    if (a.code != ErrorCode::Busy) {
      tgr::Error e;
      e.code = a.code;
      failed(e, Action::None);
    }
    return;
  }
  mainOp_ = a.op;
  pending_ = Pending::History;
  histLoading_ = true;
  setScreen(Screen::History, reset);
}

std::string App::dateLabel(int32_t t, bool withTime) const {
  if (t <= 0) return "";
  time_t lt = time_t(t) + utcOffsetMin_ * 60;
  std::tm tm{};
  gmtime_r(&lt, &tm);
  char buf[32];
  int64_t now = p_.wallClock();
  bool today = false;
  if (now > 0) {
    time_t ln = time_t(now) + utcOffsetMin_ * 60;
    std::tm tn{};
    gmtime_r(&ln, &tn);
    today = tn.tm_year == tm.tm_year && tn.tm_yday == tm.tm_yday;
  }
  if (withTime) {
    if (today) std::snprintf(buf, sizeof buf, "%02d:%02d", tm.tm_hour, tm.tm_min);
    else std::snprintf(buf, sizeof buf, "%02d.%02d %02d:%02d", tm.tm_mday, tm.tm_mon + 1, tm.tm_hour, tm.tm_min);
  } else if (today) {
    std::snprintf(buf, sizeof buf, "%02d:%02d", tm.tm_hour, tm.tm_min);
  } else {
    std::snprintf(buf, sizeof buf, "%02d.%02d.%02d", tm.tm_mday, tm.tm_mon + 1, tm.tm_year % 100);
  }
  return buf;
}

std::vector<App::Line> App::layoutMessage(const tgr::Message& m) {
  std::vector<Line> out;
  int width = p_.canvas().width() - 2 * kMargin;
  std::string who = m.out ? ui_.you : std::string(m.sender.name.view());
  if (who.empty()) who = std::string(m.postAuthor.view());
  if (who.empty()) who = histPeer_.title;
  std::string head = who + "  \xC2\xB7  " + dateLabel(m.date, true);
  out.push_back({&kFontBold, Canvas::ellipsize(kFontBold, head, width), 0, true});

  int inner = width - 12;
  auto add = [&](const Font& f, const std::string& text, int indent) {
    for (auto& l : Canvas::wrap(f, text, inner - indent)) out.push_back({&f, l, 12 + indent, false});
  };
  if (m.service) {
    add(kFontSmall, "* " + std::string(m.serviceText.view()), 0);
    return out;
  }
  if (m.isForward) add(kFontSmall, "\xE2\x86\x92 " + ui_.forwardedFrom + std::string(m.forwardFrom.view()), 0);
  if (m.hasReply) {
    std::string q(m.replyQuote.view());
    add(kFontSmall, "\xE2\x86\xA9 " + ui_.replyTo + (q.empty() ? "#" + std::to_string(m.replyToId) : q), 0);
  }
  if (m.media != tgr::MediaType::None) {
    std::string label;
    switch (m.media) {
      case tgr::MediaType::Photo: label = ls_.photo; break;
      case tgr::MediaType::Video: label = ls_.video; break;
      case tgr::MediaType::Audio: label = ls_.audio; break;
      case tgr::MediaType::Voice: label = ls_.voice; break;
      case tgr::MediaType::VideoNote: label = ls_.videoNote; break;
      case tgr::MediaType::Document: label = ls_.document; break;
      case tgr::MediaType::Sticker: label = ls_.sticker; break;
      case tgr::MediaType::Animation: label = ls_.animation; break;
      case tgr::MediaType::Poll: label = ls_.poll; break;
      case tgr::MediaType::WebPage: label = ls_.webPage; break;
      case tgr::MediaType::Contact: label = ls_.contact; break;
      case tgr::MediaType::Geo: label = ls_.geo; break;
      case tgr::MediaType::Expiring: label = ls_.expiringMedia; break;
      default: label = ls_.otherMedia; break;
    }
    std::string t(m.mediaTitle.view());
    add(kFontSmall, "[" + label + (t.empty() ? "" : ": " + t) + "]", 0);
  }
  // Text with spoilers masked.
  std::string text(m.text.view());
  if (m.textHidden && !text.empty()) {
    text = ls_.spoilerMask;
  } else if (m.entityCount) {
    std::string masked;
    size_t pos = 0;
    std::vector<std::pair<uint32_t, uint32_t>> sp;
    for (uint16_t i = 0; i < m.entityCount; ++i)
      if (m.entities[i].type == tgr::EntityType::Spoiler) sp.push_back({m.entities[i].offset, m.entities[i].length});
    std::sort(sp.begin(), sp.end());
    for (auto& s : sp) {
      if (s.first < pos || s.first + s.second > text.size()) continue;
      masked.append(text, pos, s.first - pos);
      std::string_view hidden(text.data() + s.first, s.second);
      for (size_t k = 0; k < hidden.size();) {
        nextCodepoint(hidden, k);
        masked.append("\xE2\x96\x91");  // ░
      }
      pos = s.first + s.second;
    }
    masked.append(text, pos, std::string::npos);
    text = masked;
  }
  if (!text.empty()) add(kFontBody, text, 0);
  return out;
}

void App::addHistory(const tgr::Page& p) {
  histLoading_ = false;
  bool hadEnd = histEnd_;
  // The page is newest first; older messages go in front.
  std::vector<HistMsg> older;
  for (size_t i = p.size(); i-- > 0;) older.push_back({layoutMessage(p.message(i))});
  int added = 0;
  for (auto& m : older) added += int(m.lines.size());
  msgs_.insert(msgs_.begin(), older.begin(), older.end());
  histEnd_ = p.endOfList();
  histNext_ = p.next();
  if (histEnd_ && !hadEnd) ++added;  // the "beginning of chat" marker line
  std::vector<const Line*> all = flatLines();
  if (histStickBottom_) histTopLine_ = fitFromBottom(all, int(all.size()));
  else histTopLine_ += added;
  setScreen(Screen::History, false);
}

std::vector<const App::Line*> App::flatLines() const {
  std::vector<const Line*> all;
  if (histEnd_) all.push_back(&endLine_);
  for (auto& m : msgs_)
    for (auto& l : m.lines) all.push_back(&l);
  return all;
}

int App::historyArea() const { return p_.canvas().height() - kHeaderH - kFooterH - 8; }

int App::fitFromBottom(const std::vector<const Line*>& all, int end) const {
  int h = 0, start = end;
  while (start > 0) {
    int lh = lineHeight(*all[size_t(start - 1)]);
    if (h + lh > historyArea()) break;
    h += lh;
    --start;
  }
  return start;
}

int App::visibleEnd(const std::vector<const Line*>& all, int start) const {
  int h = 0, i = start;
  while (i < int(all.size())) {
    int lh = lineHeight(*all[size_t(i)]);
    if (h + lh > historyArea()) break;
    h += lh;
    ++i;
  }
  return i;
}

// ------------------------------------------------------------------ input

void App::onButton(Button b) {
  if (b == Button::Power) {
    requestSleep();
    return;
  }
  switch (screen_) {
    case Screen::Status:
    case Screen::Checking:
      if (b == Button::Back && loginOp_) c_.cancel(loginOp_);
      return;
    case Screen::Qr:
      if (b == Button::Back) {
        if (loginOp_) c_.cancel(loginOp_);
        exit_ = ExitReason::UserBack;
      }
      return;
    case Screen::Password: {
      if (b == Button::Back) {
        if (!pw_.empty()) {
          size_t cut = pw_.size() - 1;
          while (cut > 0 && (uint8_t(pw_[cut]) & 0xC0) == 0x80) --cut;
          std::fill(pw_.begin() + long(cut), pw_.end(), '\0');
          pw_.resize(cut);
        } else if (loginOp_) {
          c_.cancel(loginOp_);
        }
        setScreen(Screen::Password, false);
        return;
      }
      if (b == Button::Confirm) {
        pressKey();
        return;
      }
      if (b == Button::Up) kbRow_ = (kbRow_ + 4) % 5;
      if (b == Button::Down) kbRow_ = (kbRow_ + 1) % 5;
      int cols = kbRow_ == 4 ? 4 : 10;
      if (b == Button::Left) kbCol_ = (kbCol_ + cols - 1) % cols;
      if (b == Button::Right) kbCol_ = (kbCol_ + 1) % cols;
      kbCol_ = std::min(kbCol_, cols - 1);
      setScreen(Screen::Password, false);
      return;
    }
    case Screen::Confirm:
      if (b == Button::Confirm) c_.confirmAccount(loginOp_);
      else if (b == Button::Back) c_.cancel(loginOp_);
      if (b == Button::Confirm || b == Button::Back) {
        status_ = ui_.loading;
        setScreen(Screen::Status);
      }
      return;
    case Screen::SavePending:
      if (b == Button::Confirm) c_.retrySave(loginOp_);
      else if (b == Button::Back) c_.cancel(loginOp_);
      if (b == Button::Confirm || b == Button::Back) {
        status_ = ui_.loading;
        setScreen(Screen::Status);
      }
      return;
    case Screen::Message:
      if (b == Button::Confirm) runAction(msgConfirm_);
      else if (b == Button::Back) runAction(msgBack_);
      return;
    case Screen::AreYouSure:
      if (b == Button::Confirm) runAction(sureAction_);
      else if (b == Button::Back) setScreen(sureReturn_);
      return;
    case Screen::List: {
      if (b == Button::Back) {
        exit_ = ExitReason::UserBack;
        return;
      }
      if (b == Button::Left || b == Button::Right) {
        int nt = (tab_ + (b == Button::Right ? 1 : 2)) % 3;
        if (rowsLoading_) return;  // one request at a time
        tab_ = nt;
        accountSel_ = 0;
        if (tab_ == 2) {
          rows_.clear();
          setScreen(Screen::List);
        } else {
          loadDialogs(true);
        }
        return;
      }
      if (tab_ == 2) {
        if (b == Button::Up) accountSel_ = (accountSel_ + 2) % 3;
        if (b == Button::Down) accountSel_ = (accountSel_ + 1) % 3;
        if (b == Button::Confirm) {
          if (accountSel_ == 2) {
            exit_ = ExitReason::UserBack;
            return;
          }
          sureAction_ = accountSel_ == 0 ? Action::LogOut : Action::Forget;
          sureReturn_ = Screen::List;
          setScreen(Screen::AreYouSure);
          return;
        }
        setScreen(Screen::List, false);
        return;
      }
      int n = int(rows_.size());
      if (b == Button::Up && sel_ > 0) --sel_;
      if (b == Button::Down && sel_ + 1 < n) ++sel_;
      int rows = listRows();
      int oldTop = top_;
      if (sel_ < top_) top_ = sel_ / rows * rows;
      if (sel_ >= top_ + rows) top_ = sel_ / rows * rows;
      if (b == Button::Down && sel_ + rows >= n && !rowsEnd_) loadDialogs(false);
      if (b == Button::Confirm) {
        openSelected();
        return;
      }
      setScreen(Screen::List, top_ != oldTop);
      return;
    }
    case Screen::History: {
      if (b == Button::Back) {
        msgs_.clear();
        histPeer_ = DialogRow();
        setScreen(Screen::List);
        return;
      }
      std::vector<const Line*> all = flatLines();
      int total = int(all.size());
      if (b == Button::Up || b == Button::Left) {
        histStickBottom_ = false;
        // Previous screen ends one line into the current one.
        histTopLine_ = fitFromBottom(all, std::min(total, histTopLine_ + 1));
        if (histTopLine_ < 3 * historyLinesPerScreen() && !histEnd_) loadHistory(false);
      }
      if (b == Button::Down || b == Button::Right) {
        int end = visibleEnd(all, histTopLine_);
        int maxTop = fitFromBottom(all, total);
        histTopLine_ = std::min(maxTop, std::max(histTopLine_ + 1, end - 1));
        histStickBottom_ = histTopLine_ >= maxTop;
      }
      setScreen(Screen::History, false);
      return;
    }
  }
}

void App::pressKey() {
  if (kbRow_ == 4) {
    switch (kbCol_) {
      case 0:
        kbPage_ = (kbPage_ + 1) % kLayoutCount;
        break;
      case 1:
        if (pw_.size() < 256) pw_.push_back(' ');
        break;
      case 2:
        onButton(Button::Back);
        return;
      case 3: {
        if (pw_.empty()) return;
        tgr::SecretBuffer sb(pw_.data(), pw_.size());
        wipePassword();
        c_.submitPassword(loginOp_, std::move(sb));
        setScreen(Screen::Checking);
        return;
      }
    }
  } else {
    std::string k = rowKey(kLayouts[kbPage_][kbRow_], kbCol_);
    if (k != " " && pw_.size() < 256) pw_ += k;
  }
  setScreen(Screen::Password, false);
}

// ------------------------------------------------------------------ drawing

int App::listRows() const { return (p_.canvas().height() - kHeaderH - kFooterH) / kRowH; }

int App::lineHeight(const Line& l) const { return l.font->lineHeight + (l.gapBefore ? 8 : 0); }

int App::historyLinesPerScreen() const {
  return (p_.canvas().height() - kHeaderH - kFooterH - 8) / kFontBody.lineHeight;
}

void App::drawHeader(const std::string& title, bool tabs) {
  Canvas& c = p_.canvas();
  if (!tabs) {
    c.text(kFontTitle, kMargin, 34, title, true, c.width() - 2 * kMargin);
  } else {
    const std::string names[3] = {ui_.chats, ui_.archive, ui_.account};
    int x = kMargin;
    for (int i = 0; i < 3; ++i) {
      int w = Canvas::measure(kFontTitle, names[i]) + 24;
      if (i == tab_) {
        c.fillRect(x, 4, w, kHeaderH - 8, true);
        c.text(kFontTitle, x + 12, 34, names[i], false);
      } else {
        c.text(kFontTitle, x + 12, 34, names[i], true);
      }
      x += w + 8;
    }
  }
  c.fillRect(0, kHeaderH - 2, c.width(), 2, true);
}

void App::drawFooter(const std::string& hints) {
  Canvas& c = p_.canvas();
  int y = c.height() - kFooterH;
  c.hline(0, y, c.width());
  c.text(kFontSmall, kMargin, y + 21, hints, true, c.width() - 2 * kMargin);
}

void App::drawCentered(const std::string& title, const std::string& body) {
  Canvas& c = p_.canvas();
  int width = c.width() - 4 * kMargin;
  auto tl = Canvas::wrap(kFontTitle, title, width, 3);
  auto bl = Canvas::wrap(kFontBody, body, width, 8);
  int h = int(tl.size()) * kFontTitle.lineHeight + (bl.empty() ? 0 : 16) + int(bl.size()) * kFontBody.lineHeight;
  int y = (c.height() - h) / 2;
  for (auto& l : tl) {
    y += kFontTitle.lineHeight;
    c.text(kFontTitle, (c.width() - Canvas::measure(kFontTitle, l)) / 2, y - kFontTitle.descent, l);
  }
  if (!bl.empty()) y += 16;
  for (auto& l : bl) {
    y += kFontBody.lineHeight;
    c.text(kFontBody, (c.width() - Canvas::measure(kFontBody, l)) / 2, y - kFontBody.descent, l);
  }
}

void App::drawQr() {
  Canvas& c = p_.canvas();
  drawHeader(ui_.scanTitle, false);
  qr::Code code;
  if (code.encode(reinterpret_cast<const uint8_t*>(qrUrl_.data()), qrUrl_.size(), qr::Ecc::Medium)) {
    int avail = c.height() - kHeaderH - kFooterH - 24;
    int scale = std::max(2, avail / (code.size() + 8));
    int side = code.size() * scale;
    int x = kMargin + 4 * scale, y = kHeaderH + (avail + 24 - side) / 2;
    c.qr(code, x, y, scale);
    int tx = x + side + 4 * scale + 8;
    int ty = kHeaderH + 60;
    for (auto& l : Canvas::wrap(kFontBody, ui_.scanSteps, c.width() - tx - kMargin)) {
      c.text(kFontBody, tx, ty, l);
      ty += kFontBody.lineHeight;
    }
    int left = int((qrExpiresAtMs_ > p_.nowMs() ? qrExpiresAtMs_ - p_.nowMs() : 0) / 1000);
    lastQrSecondsShown_ = left;
    c.text(kFontSmall, tx, ty + 24, fmt(ui_.qrExpires, (left + 9) / 10 * 10));
  }
  drawFooter(ui_.hintsQr);
}

void App::drawPassword() {
  Canvas& c = p_.canvas();
  drawHeader(ui_.passwordTitle, false);
  int y = kHeaderH + 34;
  if (!pwHint_.empty()) {
    c.text(kFontSmall, kMargin, y, ui_.passwordHint + pwHint_, true, c.width() - 2 * kMargin);
    y += kFontSmall.lineHeight;
  }
  if (pwWrong_) {
    c.text(kFontSmall, kMargin, y, ui_.passwordWrong, true);
    y += kFontSmall.lineHeight;
  }
  // Masked field.
  y += 6;
  c.rect(kMargin, y, c.width() - 2 * kMargin, 40, 2);
  size_t n = 0;
  for (size_t i = 0; i < pw_.size();) {
    nextCodepoint(pw_, i);
    ++n;
  }
  std::string dots;
  for (size_t i = 0; i < n && i < 40; ++i) dots += "\xE2\x97\x8F";  // ●
  c.text(kFontBody, kMargin + 12, y + 28, dots);
  y += 52;
  // Keyboard.
  int cellW = (c.width() - 2 * kMargin) / 10, cellH = 44;
  for (int r = 0; r < 4; ++r)
    for (int col = 0; col < 10; ++col) {
      int x = kMargin + col * cellW, yy = y + r * cellH;
      std::string k = rowKey(kLayouts[kbPage_][r], col);
      bool selected = r == kbRow_ && col == kbCol_;
      if (selected) c.fillRect(x + 1, yy + 1, cellW - 2, cellH - 2, true);
      else c.rect(x + 1, yy + 1, cellW - 2, cellH - 2);
      c.text(kFontBody, x + (cellW - Canvas::measure(kFontBody, k)) / 2, yy + 30, k, !selected);
    }
  const std::string specials[4] = {ui_.keyShift + " " + kLayoutNames[(kbPage_ + 1) % kLayoutCount], ui_.keySpace,
                                   ui_.keyErase, ui_.keyDone};
  int sw = (c.width() - 2 * kMargin) / 4, yy = y + 4 * cellH;
  for (int i = 0; i < 4; ++i) {
    int x = kMargin + i * sw;
    bool selected = kbRow_ == 4 && kbCol_ == i;
    if (selected) c.fillRect(x + 1, yy + 1, sw - 2, cellH - 2, true);
    else c.rect(x + 1, yy + 1, sw - 2, cellH - 2);
    c.text(kFontBody, x + (sw - Canvas::measure(kFontBody, specials[i])) / 2, yy + 30, specials[i], !selected);
  }
  drawFooter(ui_.hintsKeys);
}

void App::drawAccountTab() {
  Canvas& c = p_.canvas();
  const std::string items[3] = {ui_.logOut, ui_.forget, ui_.backToReader};
  int y = kHeaderH + 16;
  for (int i = 0; i < 3; ++i) {
    bool s = i == accountSel_;
    if (s) c.fillRect(kMargin, y, c.width() - 2 * kMargin, 52, true);
    c.text(kFontBody, kMargin + 16, y + 34, items[i], !s);
    y += 60;
  }
}

void App::drawList() {
  Canvas& c = p_.canvas();
  drawHeader("", true);
  if (tab_ == 2) {
    drawAccountTab();
    drawFooter(ui_.hintsList);
    return;
  }
  if (rows_.empty()) {
    c.text(kFontBody, kMargin, kHeaderH + 50, rowsLoading_ ? ui_.loading : ui_.emptyList);
    drawFooter(ui_.hintsList);
    return;
  }
  int rows = listRows();
  int w = c.width() - 2 * kMargin;
  for (int i = 0; i < rows && size_t(top_ + i) < rows_.size(); ++i) {
    const DialogRow& r = rows_[size_t(top_ + i)];
    int y = kHeaderH + i * kRowH;
    bool s = top_ + i == sel_;
    if (s) c.fillRect(0, y, c.width(), kRowH, true);
    std::string date = dateLabel(r.date, false);
    int dw = Canvas::measure(kFontSmall, date);
    std::string right;
    if (r.unread) right = std::to_string(r.unread);
    int rw = right.empty() ? 0 : Canvas::measure(kFontBold, right) + 16;
    std::string title = (r.pinned ? std::string("\xE2\x80\xA2 ") : "") + kindMark(r.kind) + r.title;
    c.text(kFontBold, kMargin, y + 25, title, !s, w - dw - 12);
    c.text(kFontSmall, kMargin + w - dw, y + 23, date, !s);
    c.text(kFontSmall, kMargin, y + 49, r.preview, !s, w - rw - 8);
    if (!right.empty()) {
      int bx = kMargin + w - rw;
      c.fillRect(bx, y + 31, rw, 24, !s);
      c.text(kFontBold, bx + 8, y + 50, right, s);
    }
    if (!s) c.hline(kMargin, y + kRowH - 1, w);
  }
  if (rowsLoading_) c.text(kFontSmall, c.width() - 120, kHeaderH - 12, ui_.loading);
  drawFooter(ui_.hintsList);
}

void App::drawHistory() {
  Canvas& c = p_.canvas();
  drawHeader(kindMark(histPeer_.kind) + histPeer_.title, false);
  std::vector<const Line*> all = flatLines();
  if (msgs_.empty()) {
    c.text(kFontBody, kMargin, kHeaderH + 50, histLoading_ ? ui_.loading : ui_.emptyList);
    drawFooter(ui_.hintsHistory);
    return;
  }
  int start = std::max(0, std::min(histTopLine_, int(all.size()) - 1));
  int end = visibleEnd(all, start);
  int y = kHeaderH + 4;
  for (int i = start; i < end; ++i) {
    const Line& l = *all[size_t(i)];
    y += lineHeight(l);
    c.text(*l.font, kMargin + l.indent, y - l.font->descent, l.text);
  }
  if (histLoading_) c.text(kFontSmall, c.width() - 120, kHeaderH - 12, ui_.loading);
  drawFooter(ui_.hintsHistory);
}

void App::render() {
  Canvas& c = p_.canvas();
  c.clear();
  switch (screen_) {
    case Screen::Status:
      drawCentered(status_, "");
      break;
    case Screen::Qr:
      drawQr();
      break;
    case Screen::Password:
      drawPassword();
      break;
    case Screen::Checking:
      drawCentered(ui_.checking, ui_.checkingNote);
      break;
    case Screen::Confirm:
      drawCentered(ui_.confirmTitle, confirmName_ + "\n" + confirmUser_);
      drawFooter(ui_.hintsConfirm);
      break;
    case Screen::SavePending:
      drawCentered(msgTitle_, msgBody_);
      drawFooter(ui_.hintsRetry);
      break;
    case Screen::Message:
      drawCentered(msgTitle_, msgBody_);
      drawFooter(msgConfirm_ == Action::Retry || msgConfirm_ == Action::Login ? ui_.hintsRetry : ui_.hintsOk);
      break;
    case Screen::AreYouSure:
      drawCentered(ui_.sure, sureAction_ == Action::LogOut ? ui_.logOut : ui_.forget + "\n\n" + ui_.forgetNote);
      drawFooter(ui_.hintsConfirm);
      break;
    case Screen::List:
      drawList();
      break;
    case Screen::History:
      drawHistory();
      break;
  }
}

}  // namespace tgapp
