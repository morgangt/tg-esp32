// TCP abridged transport (spec 7.1).
#pragma once

#include <memory>
#include <string>

#include "core/deadline.h"
#include "core/memory.h"
#include "tgreader/port.h"

namespace tgr::mt {

enum class NetStatus : uint8_t { Ok, Timeout, Closed, Cancelled, Deadline, TooLarge };

class Transport {
 public:
  explicit Transport(Port& port) : port_(port) {}
  bool connect(const std::string& ip, uint16_t port, uint32_t timeoutMs);
  void close() { sock_.reset(); }
  bool connected() const { return sock_ != nullptr; }

  NetStatus send(ByteView payload);
  // Waits for the start of a frame up to `wait` and returns its length in bytes.
  // Timeout means no byte arrived (connection still usable).
  NetStatus recvLength(size_t& len, const Deadline& wait);
  // Reads exactly n bytes of the current frame body.
  NetStatus recvBody(uint8_t* buf, size_t n, const Deadline& dl);

 private:
  NetStatus recvExact(uint8_t* buf, size_t n, const Deadline& dl);
  Port& port_;
  std::unique_ptr<Socket> sock_;
};

}  // namespace tgr::mt
