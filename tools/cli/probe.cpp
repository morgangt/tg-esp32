// Stage 1 probe: auth key exchange with a real Telegram DC and help.getConfig.
// Usage: tgr_probe [dc_id] [test]   (TGR_API_ID / TGR_API_HASH optional)
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "api/requests.h"
#include "mtproto/session.h"
#include "tgreader/linux_port.h"
#include "tl/decoder.h"

using namespace tgr;

int main(int argc, char** argv) {
  int dcId = argc > 1 ? std::atoi(argv[1]) : 2;
  bool test = argc > 2 && std::strcmp(argv[2], "test") == 0;
  LinuxPort port("/tmp/tgr-probe-sd", "/tmp/tgr-probe-nvs");
  mem::setPort(&port);
  mt::Clock clock(port);
  mt::Session s(port, clock, {});
  mt::DcEndpoint dc{};
  for (auto& d : mt::builtinDcs(test))
    if (d.id == dcId) dc = d;
  uint64_t t0 = port.monotonicMs();
  if (!s.connect(dc, 10000)) {
    std::printf("connect to %s failed\n", dc.ip.c_str());
    return 1;
  }
  auto hs = mt::createAuthKey(s, dcId, test, mt::builtinRsaKeys(test), Deadline::in(port, 30000));
  std::printf("handshake: %s in %llu ms\n", errorName(hs.code), (unsigned long long)(port.monotonicMs() - t0));
  if (hs.code != ErrorCode::Ok) return 1;
  s.setAuthKey(hs.key, hs.salt);
  api::InitParams ip;
  const char* id = std::getenv("TGR_API_ID");
  ip.apiId = id ? std::atoi(id) : 1;
  ip.deviceModel = "Linux bench";
  ip.systemVersion = "Linux";
  ip.appVersion = "0.7.0";
  ip.systemLangCode = ip.langCode = "en";
  Bytes q = api::wrapInit(ip, ByteView(api::helpGetConfig()));
  auto out = s.invoke(ByteView(q), Deadline::in(port, 15000));
  if (out.kind == mt::RpcOutcome::Kind::RpcError) {
    std::printf("rpc_error %d %s (encrypted session works)\n", out.errorCode, out.errorMessage.c_str());
    return 0;
  }
  if (!out.ok()) {
    std::printf("invoke failed: %s\n", errorName(out.code));
    return 1;
  }
  Arena arena;
  tl::Decoder dec(arena, {});
  tl::Reader r(out.body.view());
  const tl::Object* cfg = dec.decodeObject(r);
  if (!cfg) {
    std::printf("decode failed: %s\n", errorName(dec.error()));
    return 1;
  }
  std::printf("config: %s this_dc=%d, %u objects\n", tl::ctorName(cfg->ctor),
              (*cfg)[tl::f::config::this_dc].asInt(), dec.objects());
  if (auto* v = (*cfg)[tl::f::config::dc_options].vec()) {
    for (uint32_t i = 0; i < v->size(); ++i) {
      const tl::Object* o = (*v)[i].obj();
      std::printf("  dc %d %.*s:%d flags=%x\n", (*o)[tl::f::dcOption::id].asInt(),
                  int((*o)[tl::f::dcOption::ip_address].str().size()), (*o)[tl::f::dcOption::ip_address].str().data(),
                  (*o)[tl::f::dcOption::port].asInt(), (*o)[tl::f::dcOption::flags].asInt());
    }
  }
  return 0;
}
