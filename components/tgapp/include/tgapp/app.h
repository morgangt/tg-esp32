// Minimal Telegram app UI for the X4C (spec 2.5, plan T2.4/T4.6/T5.5):
// login (QR, 2FA by buttons, account confirmation), dialog list with archive
// and account tabs, history. Platform independent: draws into a 1-bit Canvas
// and reads buttons through Platform, so it runs and is tested on Linux.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "tgapp/canvas.h"
#include "tgreader/client.h"

namespace tgapp {

enum class Button : uint8_t { None, Up, Down, Left, Right, Confirm, Back, Power };

class Platform {
 public:
  virtual ~Platform() = default;
  virtual Canvas& canvas() = 0;
  // Pushes the canvas to the panel; full = flashing full refresh.
  virtual void present(bool full) = 0;
  virtual Button waitButton(uint32_t timeoutMs) = 0;
  virtual uint64_t nowMs() = 0;
  // Unix time in seconds, 0 if unknown (used only for date labels).
  virtual int64_t wallClock() { return 0; }
  // Called once after the first screen is on the panel (boot guard).
  virtual void firstScreenShown() {}
};

enum class ExitReason : uint8_t { None, UserBack, Sleep, Fatal };

struct UiStrings {
  std::string chats = "Чаты";
  std::string archive = "Архив";
  std::string account = "Аккаунт";
  std::string restoring = "Восстановление сессии…";
  std::string connecting = "Подключение…";
  std::string loading = "Загрузка…";
  std::string scanTitle = "Вход в Telegram";
  std::string scanSteps =
      "1. Откройте Telegram на телефоне\n2. Настройки → Устройства → Подключить устройство\n3. Наведите камеру на "
      "этот код";
  std::string qrExpires = "Код обновится через %d с";
  std::string passwordTitle = "Облачный пароль";
  std::string passwordHint = "Подсказка: ";
  std::string passwordWrong = "Неверный пароль, попробуйте ещё раз";
  std::string checking = "Проверка пароля…";
  std::string checkingNote = "Это может занять до минуты";
  std::string confirmTitle = "Это ваш аккаунт?";
  std::string saveFailed = "Не удалось сохранить сессию на SD-карту";
  std::string emptyList = "Здесь пока пусто";
  std::string endOfHistory = "— начало переписки —";
  std::string you = "Вы";
  std::string forwardedFrom = "Переслано от ";
  std::string replyTo = "В ответ: ";
  std::string logOut = "Выйти из Telegram";
  std::string forget = "Забыть аккаунт на ридере";
  std::string backToReader = "Вернуться в CrossPoint";
  std::string sure = "Вы уверены?";
  std::string forgetNote = "Сессия на телефоне останется активной: завершите её в Настройки → Устройства.";
  std::string loggedOut = "Вы вышли из Telegram";
  std::string forgotten = "Аккаунт удалён с ридера";
  std::string revoked = "Сеанс завершён с другого устройства";
  std::string cancelled = "Вход отменён";
  std::string errorTitle = "Ошибка";
  std::string noNetwork = "Нет соединения с Telegram";
  std::string floodWait = "Слишком много запросов, подождите %d с";
  std::string storageMissing = "SD-карта недоступна";
  std::string storageForeign = "Сессия на карте создана на другом ридере";
  std::string storageCorrupt = "Файл сессии на карте повреждён";
  std::string accessDenied = "Нет доступа к этому чату";
  std::string hintsList = "▲▼ выбор   ◀▶ вкладки   ● открыть   Назад — выход";
  std::string hintsHistory = "▲ раньше   ▼ позже   Назад — к чатам";
  std::string hintsQr = "Назад — вернуться в CrossPoint";
  std::string hintsKeys = "Стрелки — выбор   ● ввод   Назад — стереть";
  std::string hintsConfirm = "● да   Назад — нет";
  std::string hintsRetry = "● повторить   Назад — выход";
  std::string hintsOk = "● продолжить   Назад — выход";
  std::string keyShift = "Раскладка";
  std::string keySpace = "Пробел";
  std::string keyErase = "Стереть";
  std::string keyDone = "Готово";
};

class App {
 public:
  App(Platform& platform, tgr::TgClient& client, const tgr::Strings& libStrings, UiStrings ui = UiStrings());
  ~App();

  void start();
  // Handles pending client events, redraws if needed and waits up to waitMs
  // for one button. Returns false once the app wants to exit.
  bool step(uint32_t waitMs);
  ExitReason exitReason() const { return exit_; }
  void requestSleep();
  void setUtcOffsetMinutes(int m) { utcOffsetMin_ = m; }

 private:
  enum class Screen : uint8_t {
    Status, Qr, Password, Checking, Confirm, SavePending, List, History, Message, AreYouSure
  };
  enum class Action : uint8_t { None, Login, Retry, Exit, LogOut, Forget, ForgetAndLogin };

  struct DialogRow {
    tgr::PeerKey peer;
    tgr::ChatKind kind = tgr::ChatKind::Private;
    std::string title, preview;
    int32_t date = 0;
    int32_t unread = 0;
    bool pinned = false;
  };
  struct Line {
    const Font* font;
    std::string text;
    int indent = 0;
    bool gapBefore = false;
  };
  struct HistMsg {
    std::vector<Line> lines;
  };

  void handle(tgr::Event& e);
  void onButton(Button b);
  void render();
  void setScreen(Screen s, bool full = true);

  void drawHeader(const std::string& title, bool tabs);
  void drawFooter(const std::string& hints);
  void drawCentered(const std::string& title, const std::string& body);
  void drawList();
  void drawHistory();
  void drawQr();
  void drawPassword();
  void drawAccountTab();

  void beginLogin();
  void loadDialogs(bool reset);
  void loadHistory(bool reset);
  void openSelected();
  void failed(const tgr::Error& err, Action retry);
  void showMessage(const std::string& title, const std::string& body, Action confirm, Action back);
  void runAction(Action a);
  void addDialogs(const tgr::Page& p);
  void addHistory(const tgr::Page& p);
  std::vector<Line> layoutMessage(const tgr::Message& m);
  std::string dateLabel(int32_t t, bool withTime) const;
  void pressKey();
  void wipePassword();
  int listRows() const;
  int historyLinesPerScreen() const;
  int lineHeight(const Line& l) const;
  std::vector<const Line*> flatLines() const;
  int historyArea() const;
  int fitFromBottom(const std::vector<const Line*>& all, int end) const;
  int visibleEnd(const std::vector<const Line*>& all, int start) const;

  Platform& p_;
  tgr::TgClient& c_;
  const tgr::Strings& ls_;
  UiStrings ui_;
  ExitReason exit_ = ExitReason::None;
  bool dirty_ = true;
  bool fullRefresh_ = true;
  bool firstShown_ = false;
  int utcOffsetMin_ = 0;

  Screen screen_ = Screen::Status;
  std::string status_;
  tgr::OpId loginOp_ = 0;
  tgr::OpId mainOp_ = 0;
  enum class Pending : uint8_t { None, Restore, Login, Dialogs, History, LogOut, Forget };
  Pending pending_ = Pending::None;
  Pending retry_ = Pending::None;

  // QR
  std::string qrUrl_;
  uint64_t qrExpiresAtMs_ = 0;
  int lastQrSecondsShown_ = -1;

  // Password
  std::string pw_;
  std::string pwHint_;
  bool pwWrong_ = false;
  int kbPage_ = 0, kbRow_ = 0, kbCol_ = 0;

  // Confirmation / messages
  std::string confirmName_, confirmUser_;
  std::string msgTitle_, msgBody_;
  Action msgConfirm_ = Action::None, msgBack_ = Action::None;
  Action sureAction_ = Action::None;
  Screen sureReturn_ = Screen::List;

  // Dialog list
  int tab_ = 0;  // 0 chats, 1 archive, 2 account
  std::vector<DialogRow> rows_;
  tgr::Cursor rowsNext_;
  bool rowsEnd_ = false;
  bool rowsLoading_ = false;
  int sel_ = 0, top_ = 0;
  int accountSel_ = 0;

  // History
  DialogRow histPeer_;
  std::vector<HistMsg> msgs_;  // oldest first
  tgr::Cursor histNext_;
  bool histEnd_ = false;
  bool histLoading_ = false;
  int histTopLine_ = 0;  // first visible line index over all lines
  bool histStickBottom_ = true;
  Line endLine_{&kFontSmall, "", 0, true};
};

}  // namespace tgapp
