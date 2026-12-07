#!/usr/bin/env python3
"""Fake Telegram server for integration tests of esp32-tgreader.

Independent implementation of the server side of MTProto 2.0 (Python
`cryptography` + hashlib): abridged transport, auth key creation with RSA_PAD,
encrypted messages, QR login (exportLoginToken / updateLoginToken /
loginTokenMigrateTo / importLoginToken), SRP 2FA, logOut, getUsers,
getDialogs and getHistory over a generated dataset.

Usage: fake_tg.py --scenario '{"twofa": "pw", "account_dc": 2}'
Prints "READY base=<port> n=<rsa modulus hex>" when listening. DC i listens on
base+i. Commands on stdin (one per line): scan, revoke, quit.
"""
import argparse
import hashlib
import json
import os
import secrets
import socket
import struct
import sys
import threading
import time
import zlib

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from tlschema import Schema, tl_bytes  # noqa: E402

SCHEMA_DIR = os.path.join(HERE, "..", "..", "components", "tgreader", "schema")
S = Schema([os.path.join(SCHEMA_DIR, "mtproto.tl"), os.path.join(SCHEMA_DIR, "api.tl")])

DH_PRIME = int(
    "c71caeb9c6b1c9048e6c522f70f13f73980d40238e3e21c14934d037563d930f48198a0aa7c14058229493d22530f4db"
    "fa336f6e0ac925139543aed44cce7c3720fd51f69458705ac68cd4fe6b6b13abdc9746512969328454f18faf8c595f64"
    "2477fe96bb2a941d5bcd1d4ac8cc49880708fa9b378e3c4f3a9060bee67cf9a4a4a695811051907e162753b56b0f6b41"
    "0dba74d8a84b2a14b3144e0ef1284754fd17ed950d5965b4b9dd46582db1178d169c6bc465b0d6ff9ca3928fef5b9ae4"
    "e418fc15e83ebea0f87fa9ff5eed70050ded2849f47bf959d956850ce929851f0d8115f635b105ee2e4e15d04b2454bf"
    "6f4fadf034b10403119cd8e3b92fcc5b", 16)
G = 3

LOCK = threading.RLock()


def sha1(b):
    return hashlib.sha1(b).digest()


def sha256(b):
    return hashlib.sha256(b).digest()


def ige(key, iv, data, encrypt):
    if encrypt:
        e = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
        pc, pp = iv[:16], iv[16:]
        out = b""
        for i in range(0, len(data), 16):
            p = data[i:i + 16]
            c = bytes(a ^ b for a, b in zip(e.update(bytes(x ^ y for x, y in zip(p, pc))), pp))
            out += c
            pc, pp = c, p
        return out
    d = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    pc, pp = iv[:16], iv[16:]
    out = b""
    for i in range(0, len(data), 16):
        c = data[i:i + 16]
        p = bytes(a ^ b for a, b in zip(d.update(bytes(x ^ y for x, y in zip(c, pp))), pc))
        out += p
        pc, pp = c, p
    return out


def i2b(n, size=256):
    return n.to_bytes(size, "big")


def kdf(auth_key, msg_key, x):
    a = sha256(msg_key + auth_key[x:x + 36])
    b = sha256(auth_key[40 + x:40 + x + 36] + msg_key)
    return a[:8] + b[8:24] + a[24:32], b[:8] + a[8:24] + b[24:32]


def is_prime(n):
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def rand_prime(bits):
    while True:
        c = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_prime(c):
            return c


# ---------------------------------------------------------------- dataset

SELF_ID = 777000111


def build_dataset(sc):
    """Users, chats and dialogs of the fake account."""
    now = int(time.time())
    users = {}
    chats = {}
    dialogs = []  # dicts: peer(type,id), folder, pinned, messages(list of tl dicts newest first)

    def user(uid, first, last="", bot=False, username=None, min_=False):
        u = {"_": "user", "id": uid, "access_hash": uid * 7 + 1, "first_name": first, "bot": bot}
        if bot:
            u["bot_info_version"] = 1  # shares flags.14 with `bot`
        if last:
            u["last_name"] = last
        if username:
            u["username"] = username
        if min_:
            u["min"] = True
        users[uid] = u
        return u

    user(SELF_ID, "Ридер", "Тестов", username="reader_test")["self"] = True
    peer_user = lambda uid: {"_": "peerUser", "user_id": uid}  # noqa: E731
    peer_chat = lambda cid: {"_": "peerChat", "chat_id": cid}  # noqa: E731
    peer_chan = lambda cid: {"_": "peerChannel", "channel_id": cid}  # noqa: E731

    def msg(mid, peer, date, text, **kw):
        m = {"_": "message", "id": mid, "peer_id": peer, "date": date, "message": text}
        m.update(kw)
        return m

    n_private = sc.get("private_chats", 110)
    t = now - 10
    # Private chats with rich content in the first one.
    for i in range(n_private):
        uid = 1000 + i
        user(uid, f"Пользователь{i}", "Ф" if i % 2 else "")
        msgs = []
        count = sc.get("history_len", 50) if i == 0 else 3
        for k in range(count, 0, -1):
            mid = k
            date = t - (count - k) * 60
            kw = {}
            text = f"Сообщение {k} в чате {i}"
            if i == 0:
                if k == count:
                    text = "А😀Б жирный"
                    kw["entities"] = [{"_": "messageEntityBold", "offset": 3, "length": 1},
                                      {"_": "messageEntityItalic", "offset": 1, "length": 1},  # inside surrogate pair
                                      {"_": "messageEntitySpoiler", "offset": 5, "length": 6}]
                elif k == count - 1:
                    kw["fwd_from"] = {"_": "messageFwdHeader", "from_name": "Скрытый Иван", "date": date - 100}
                elif k == count - 2:
                    kw["reply_to"] = {"_": "messageReplyHeader", "reply_to_msg_id": k - 1, "quote_text": "цитата"}
                elif k == count - 3:
                    text = ""
                    kw["media"] = {"_": "messageMediaPhoto", "ttl_seconds": 10, "photo": {"_": "photoEmpty", "id": 1}}
                elif k == count - 4:
                    text = "подпись"
                    kw["media"] = {"_": "messageMediaDocument", "voice": True,
                                   "document": {"_": "documentEmpty", "id": 2}}
                elif k == count - 5:
                    kw["ttl_period"] = 3600  # still visible
                elif k == count - 6:
                    kw["ttl_period"] = 60    # expired long ago
                    date = now - 100000
                elif k == count - 7:
                    m = {"_": "messageService", "id": mid, "peer_id": peer_user(uid), "date": date,
                         "action": {"_": "messageActionPinMessage"}}
                    msgs.append(m)
                    continue
                elif k == count - 8:
                    text = "Опрос?"
                    kw["media"] = {"_": "messageMediaPoll",
                                   "poll": {"_": "poll", "id": 5, "question": {"_": "textWithEntities",
                                            "text": "Как дела?", "entities": []}, "answers": [], "hash": 0},
                                   "results": {"_": "pollResults"}}
                kw["out"] = (k % 3 == 0)
            msgs.append(msg(mid, peer_user(uid), date, text, **kw))
        dialogs.append({"peer": ("user", uid), "folder": 0, "pinned": i in (5, 7), "messages": msgs,
                        "unread": i % 4})
        t -= 600
    # Bot
    user(5000, "ТестБот", bot=True, username="test_bot")
    dialogs.append({"peer": ("user", 5000), "folder": 0, "pinned": False, "unread": 0,
                    "messages": [msg(1, peer_user(5000), t, "/start", entities=[
                        {"_": "messageEntityBotCommand", "offset": 0, "length": 6}])]})
    # Basic group with a min user as sender.
    chats[300] = {"_": "chat", "id": 300, "title": "Группа", "photo": {"_": "chatPhotoEmpty"},
                  "participants_count": 3, "date": t, "version": 1}
    user(6000, "Мин", min_=True)
    dialogs.append({"peer": ("chat", 300), "folder": 0, "pinned": False, "unread": 2,
                    "messages": [msg(2, peer_chat(300), t - 1, "привет из группы", from_id=peer_user(6000)),
                                 msg(1, peer_chat(300), t - 2, "первое", from_id=peer_user(1000))]})
    # Supergroup and channels
    chats[400] = {"_": "channel", "id": 400, "access_hash": 4001, "title": "Супергруппа", "megagroup": True,
                  "photo": {"_": "chatPhotoEmpty"}, "date": t}
    chats[500] = {"_": "channel", "id": 500, "access_hash": 5001, "title": "Канал", "broadcast": True,
                  "photo": {"_": "chatPhotoEmpty"}, "date": t}
    chats[600] = {"_": "channel", "id": 600, "access_hash": 6001, "title": "Приватный канал", "broadcast": True,
                  "photo": {"_": "chatPhotoEmpty"}, "date": t}
    for cid in (400, 500, 600):
        msgs = []
        for k in range(30, 0, -1):
            kw = {"post_author": "Автор"} if cid == 500 else {"from_id": peer_user(1000 + k % 5)}
            msgs.append(msg(k, peer_chan(cid), t - 3 - (30 - k) * 30, f"Пост {k} канала {cid}", **kw))
        dialogs.append({"peer": ("channel", cid), "folder": 0, "pinned": cid in (500, 600), "unread": 0,
                        "messages": msgs})
    # Archive
    for i in range(5):
        uid = 8000 + i
        user(uid, f"Архив{i}")
        dialogs.append({"peer": ("user", uid), "folder": 1, "pinned": False, "unread": 0,
                        "messages": [msg(1, peer_user(uid), now - 86400 * (i + 1), f"архивное {i}")]})
    return users, chats, dialogs


# ---------------------------------------------------------------- server

class State:
    def __init__(self, sc, base):
        self.sc = sc
        self.base = base
        self.keys = {}            # key_id -> {"key": bytes, "dc": int}
        self.authorized = {}      # key_id -> user id
        self.login = {}           # key_id -> {"state": "new"/"scanned", "token": bytes}
        self.tokens = {}          # migrate token -> True
        self.conns = {}           # key_id -> Connection (latest)
        self.srp = {}             # srp_id -> b
        self.users, self.chats, self.dialogs = build_dataset(sc)
        self.account_dc = sc.get("account_dc", 2)
        self.twofa = sc.get("twofa")
        self.salt1 = secrets.token_bytes(40)
        self.salt2 = secrets.token_bytes(16)
        self.rsa = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        nums = self.rsa.private_numbers()
        self.n, self.e, self.d = nums.public_numbers.n, nums.public_numbers.e, nums.d
        self.fingerprint = struct.unpack("<q", sha1(tl_bytes(i2b(self.n)) + tl_bytes(i2b(self.e, 3)))[-8:])[0]
        self.bad_salt_once = sc.get("bad_salt_first", False)
        self.flood_dialogs = sc.get("flood_dialogs", 0)
        self.big_history = sc.get("big_history", False)
        self.msg_counter = 0
        self.calls = []           # (dc, method) log for assertions

    def msg_id(self):
        with LOCK:
            self.msg_counter += 1
            return (int(time.time()) << 32) | ((self.msg_counter * 4) & 0xFFFFFFFF) | 1


class Connection(threading.Thread):
    def __init__(self, st, sock, dc):
        super().__init__(daemon=True)
        self.st, self.sock, self.dc = st, sock, dc
        self.key = None
        self.key_id = None
        self.session_id = None
        self.salt = None
        self.seq = 0
        self.wlock = threading.Lock()
        self.hs = {}

    # ---- framing
    def recv_exact(self, n):
        b = b""
        while len(b) < n:
            c = self.sock.recv(n - len(b))
            if not c:
                raise EOFError
            b += c
        return b

    def recv_frame(self):
        h = self.recv_exact(1)[0]
        if h == 0x7F:
            n = int.from_bytes(self.recv_exact(3), "little")
        else:
            n = h
        return self.recv_exact(n * 4)

    def send_frame(self, data):
        n = len(data) // 4
        hdr = bytes([n]) if n < 0x7F else b"\x7f" + n.to_bytes(3, "little")
        with self.wlock:
            self.sock.sendall(hdr + data)

    # ---- plain / encrypted
    def send_plain(self, body):
        self.send_frame(struct.pack("<qqI", 0, self.st.msg_id(), len(body)) + body)

    def send_enc(self, body, content=True):
        seq = self.seq * 2 + 1 if content else self.seq * 2
        if content:
            self.seq += 1
        inner = struct.pack("<QQQiI", self.salt, self.session_id, self.st.msg_id(), seq, len(body)) + body
        pad = 12 + (-(len(inner) + 12)) % 16
        plain = inner + secrets.token_bytes(pad)
        msg_key = sha256(self.key[88 + 8:88 + 8 + 32] + plain)[8:24]
        k, iv = kdf(self.key, msg_key, 8)
        self.send_frame(struct.pack("<Q", self.key_id) + msg_key + ige(k, iv, plain, True))

    def run(self):
        try:
            if self.recv_exact(1) != b"\xef":
                return
            while True:
                frame = self.recv_frame()
                if struct.unpack_from("<q", frame, 0)[0] == 0:
                    self.handle_plain(frame)
                else:
                    self.handle_enc(frame)
        except (EOFError, ConnectionError, OSError):
            pass
        finally:
            try:
                self.sock.close()
            except OSError:
                pass

    # ---- handshake
    def handle_plain(self, frame):
        n = struct.unpack_from("<I", frame, 16)[0]
        body = frame[20:20 + n]
        obj, _ = S.decode(body)
        name = obj["_"]
        hs = self.hs
        if name == "req_pq_multi":
            hs["nonce"] = obj["nonce"]
            hs["server_nonce"] = secrets.token_bytes(16)
            p, q = rand_prime(31), rand_prime(31)
            hs["p"], hs["q"] = min(p, q), max(p, q)
            pq = (p * q).to_bytes(8, "big").lstrip(b"\0")
            self.send_plain(S.encode({"_": "resPQ", "nonce": hs["nonce"], "server_nonce": hs["server_nonce"],
                                      "pq": pq, "server_public_key_fingerprints": [self.st.fingerprint]}))
        elif name == "req_DH_params":
            assert obj["nonce"] == hs["nonce"] and obj["server_nonce"] == hs["server_nonce"]
            assert int.from_bytes(obj["p"], "big") == hs["p"] and int.from_bytes(obj["q"], "big") == hs["q"]
            assert obj["public_key_fingerprint"] == self.st.fingerprint
            c = int.from_bytes(obj["encrypted_data"], "big")
            kae = i2b(pow(c, self.st.d, self.st.n))
            temp_key = bytes(a ^ b for a, b in zip(kae[:32], sha256(kae[32:])))
            dwh = ige(temp_key, b"\0" * 32, kae[32:], False)
            data_with_padding = dwh[:192][::-1]
            assert sha256(temp_key + data_with_padding) == dwh[192:], "RSA_PAD hash"
            inner, _ = S.decode(data_with_padding)
            assert inner["_"] == "p_q_inner_data_dc"
            assert inner["nonce"] == hs["nonce"]
            expect_dc = self.dc + (10000 if self.st.sc.get("test_dc") else 0)
            assert inner["dc"] == expect_dc, (inner["dc"], expect_dc)
            hs["new_nonce"] = inner["new_nonce"]
            hs["a"] = secrets.randbits(2048)
            g_a = pow(G, hs["a"], DH_PRIME)
            answer = S.encode({"_": "server_DH_inner_data", "nonce": hs["nonce"], "server_nonce": hs["server_nonce"],
                               "g": G, "dh_prime": i2b(DH_PRIME), "g_a": i2b(g_a), "server_time": int(time.time())})
            awh = sha1(answer) + answer
            awh += secrets.token_bytes((-len(awh)) % 16)
            nn, sn = hs["new_nonce"], hs["server_nonce"]
            tk = sha1(nn + sn) + sha1(sn + nn)[:12]
            tiv = sha1(sn + nn)[12:] + sha1(nn + nn) + nn[:4]
            hs["tk"], hs["tiv"] = tk, tiv
            self.send_plain(S.encode({"_": "server_DH_params_ok", "nonce": hs["nonce"], "server_nonce": sn,
                                      "encrypted_answer": ige(tk, tiv, awh, True)}))
        elif name == "set_client_DH_params":
            dec = ige(hs["tk"], hs["tiv"], obj["encrypted_data"], False)
            inner, end = S.decode(dec, 20)
            assert sha1(dec[20:end]) == dec[:20], "client DH hash"
            g_b = int.from_bytes(inner["g_b"], "big")
            assert 1 < g_b < DH_PRIME - 1
            key = i2b(pow(g_b, hs["a"], DH_PRIME))
            aux = sha1(key)[:8]
            key_id = struct.unpack("<Q", sha1(key)[-8:])[0]
            nnh1 = sha1(hs["new_nonce"] + b"\x01" + aux)[-16:]
            with LOCK:
                self.st.keys[key_id] = {"key": key, "dc": self.dc}
            self.send_plain(S.encode({"_": "dh_gen_ok", "nonce": hs["nonce"], "server_nonce": hs["server_nonce"],
                                      "new_nonce_hash1": nnh1}))
            self.hs = {"salt": struct.unpack("<Q", hs["new_nonce"][:8])[0] ^ struct.unpack("<Q", hs["server_nonce"][:8])[0]}
            with LOCK:
                self.st.keys[key_id]["salt"] = self.hs["salt"]

    def handle_enc(self, frame):
        key_id = struct.unpack_from("<Q", frame, 0)[0]
        with LOCK:
            entry = self.st.keys.get(key_id)
        if entry is None:
            self.send_frame(struct.pack("<i", -404))
            raise EOFError
        key = entry["key"]
        msg_key = frame[8:24]
        k, iv = kdf(key, msg_key, 0)
        plain = ige(k, iv, frame[24:], False)
        assert sha256(key[88:88 + 32] + plain)[8:24] == msg_key, "client msg_key"
        salt, session_id, msg_id, seqno, length = struct.unpack_from("<QQQiI", plain, 0)
        assert msg_id % 4 == 0, "client msg_id must be divisible by 4"
        pad = len(plain) - 32 - length
        assert 12 <= pad <= 1024, f"padding {pad}"
        body = plain[32:32 + length]
        self.key, self.key_id = key, key_id
        with LOCK:
            self.st.conns[key_id] = self
        if self.session_id != session_id:
            self.session_id = session_id
            self.seq = 0
            self.salt = entry.get("salt", 1)
            self.send_enc(S.encode({"_": "new_session_created", "first_msg_id": msg_id, "unique_id": 1,
                                    "server_salt": self.salt}))
        obj, _ = S.decode(body)
        if obj["_"] == "msgs_ack":
            return
        if self.st.bad_salt_once:
            self.st.bad_salt_once = False
            self.salt = (self.salt + 1) & 0xFFFFFFFFFFFFFFFF
            with LOCK:
                entry["salt"] = self.salt
            self.send_enc(S.encode({"_": "bad_server_salt", "bad_msg_id": msg_id, "bad_msg_seqno": seqno,
                                    "error_code": 48, "new_server_salt": self.salt}), content=False)
            return
        if salt != self.salt:
            self.send_enc(S.encode({"_": "bad_server_salt", "bad_msg_id": msg_id, "bad_msg_seqno": seqno,
                                    "error_code": 48, "new_server_salt": self.salt}), content=False)
            return
        # unwrap
        while obj["_"] in ("invokeWithLayer", "initConnection", "invokeWithoutUpdates"):
            if obj["_"] == "initConnection":
                assert obj["device_model"], "device_model"
            obj = obj["query"]
        with LOCK:
            self.st.calls.append((self.dc, obj["_"]))
        result = self.dispatch(obj)
        if result is None:
            return
        if isinstance(result, tuple):
            code, message = result
            res_body = S.encode({"_": "rpc_error", "error_code": code, "error_message": message})
        else:
            res_body = S.encode(result) if isinstance(result, dict) else result
            if len(res_body) > 4096 and self.st.sc.get("gzip", True):
                res_body = struct.pack("<I", 0x3072CFA1) + tl_bytes(zlib.compress(res_body))
        self.send_enc(struct.pack("<IQ", 0xF35C6D01, msg_id) + res_body)

    # ---- API
    def user_obj(self, uid):
        u = dict(self.st.users[uid])
        return u

    def authorize(self):
        with LOCK:
            self.st.authorized[self.key_id] = SELF_ID
        return {"_": "auth.authorization", "user": self.user_obj(SELF_ID)}

    def dispatch(self, q):
        name = q["_"]
        st = self.st
        if name == "help.getConfig":
            opts = [{"_": "dcOption", "id": i, "ip_address": "127.0.0.1", "port": st.base + i} for i in range(1, 6)]
            return {"_": "config", "date": int(time.time()), "expires": int(time.time()) + 3600, "test_mode": False,
                    "this_dc": self.dc, "dc_options": opts, "dc_txt_domain_name": "", "me_url_prefix": "",
                    "chat_size_max": 200, "megagroup_size_max": 200000}
        if name == "auth.exportLoginToken":
            with LOCK:
                lg = st.login.setdefault(self.key_id, {"state": "new"})
            if lg["state"] == "new":
                lg["token"] = secrets.token_bytes(16)
                delay = st.sc.get("scan_after")
                if delay is not None:
                    threading.Timer(delay, self.push_scan).start()
                return {"_": "auth.loginToken", "expires": int(time.time()) + st.sc.get("token_ttl", 30),
                        "token": lg["token"]}
            if st.account_dc != self.dc:
                tok = secrets.token_bytes(16)
                st.tokens[tok] = True
                return {"_": "auth.loginTokenMigrateTo", "dc_id": st.account_dc, "token": tok}
            if st.twofa:
                return (401, "SESSION_PASSWORD_NEEDED")
            return {"_": "auth.loginTokenSuccess", "authorization": self.authorize()}
        if name == "auth.importLoginToken":
            if q["token"] not in st.tokens:
                return (400, "AUTH_TOKEN_INVALID")
            if st.twofa:
                return (401, "SESSION_PASSWORD_NEEDED")
            return {"_": "auth.loginTokenSuccess", "authorization": self.authorize()}
        if name == "account.getPassword":
            x = self.srp_x(st.twofa.encode())
            v = pow(G, x, DH_PRIME)
            k = int.from_bytes(sha256(i2b(DH_PRIME) + i2b(G)), "big")
            b = secrets.randbits(2048)
            B = (k * v + pow(G, b, DH_PRIME)) % DH_PRIME
            srp_id = secrets.randbits(62)
            with LOCK:
                st.srp = {srp_id: (b, B, v)}
            return {"_": "account.password", "has_password": True,
                    "current_algo": {"_": "passwordKdfAlgoSHA256SHA256PBKDF2HMACSHA512iter100000SHA256ModPow",
                                     "salt1": st.salt1, "salt2": st.salt2, "g": G, "p": i2b(DH_PRIME)},
                    "srp_B": i2b(B), "srp_id": srp_id, "hint": "подсказка",
                    "new_algo": {"_": "passwordKdfAlgoUnknown"},
                    "new_secure_algo": {"_": "securePasswordKdfAlgoUnknown"},
                    "secure_random": secrets.token_bytes(32)}
        if name == "auth.checkPassword":
            pw = q["password"]
            with LOCK:
                entry = st.srp.pop(pw["srp_id"], None)
            if entry is None:
                return (400, "SRP_ID_INVALID")
            b, B, v = entry
            A = int.from_bytes(pw["A"], "big")
            u = int.from_bytes(sha256(i2b(A) + i2b(B)), "big")
            Ss = pow(A * pow(v, u, DH_PRIME) % DH_PRIME, b, DH_PRIME)
            K = sha256(i2b(Ss))
            hp, hg = sha256(i2b(DH_PRIME)), sha256(i2b(G))
            m1 = sha256(bytes(x ^ y for x, y in zip(hp, hg)) + sha256(st.salt1) + sha256(st.salt2) +
                        i2b(A) + i2b(B) + K)
            if m1 != pw["M1"]:
                return (400, "PASSWORD_HASH_INVALID")
            return self.authorize()
        if name == "auth.logOut":
            with LOCK:
                st.authorized.pop(self.key_id, None)
                st.keys.pop(self.key_id, None)
            return {"_": "auth.loggedOut"}
        # Everything below requires authorization.
        with LOCK:
            uid = st.authorized.get(self.key_id)
        if uid is None:
            return (401, "AUTH_KEY_UNREGISTERED")
        if name == "users.getUsers":
            return S._encode_value("Vector<User>", [self.user_obj(SELF_ID)])
        if name == "messages.getDialogs":
            if st.flood_dialogs:
                st.flood_dialogs = 0
                return (420, "FLOOD_WAIT_7")
            return self.get_dialogs(q)
        if name == "messages.getHistory":
            return self.get_history(q)
        return (400, "METHOD_NOT_SUPPORTED")

    def srp_x(self, password):
        st = self.st
        sh = lambda d, s: sha256(s + d + s)  # noqa: E731
        ph1 = sh(sh(password, st.salt1), st.salt2)
        return int.from_bytes(sh(hashlib.pbkdf2_hmac("sha512", ph1, st.salt1, 100000), st.salt2), "big")

    def push_scan(self):
        with LOCK:
            lg = self.st.login.get(self.key_id)
            if not lg or lg["state"] != "new":
                return
            lg["state"] = "scanned"
            conn = self.st.conns.get(self.key_id)
        if conn:
            try:
                conn.send_enc(S.encode({"_": "updateShort", "update": {"_": "updateLoginToken"},
                                        "date": int(time.time())}))
            except OSError:
                pass

    # ---- reading
    def peer_tuple(self, ip):
        t = ip["_"]
        if t == "inputPeerUser":
            return ("user", ip["user_id"]), ip["access_hash"]
        if t == "inputPeerChat":
            return ("chat", ip["chat_id"]), None
        if t == "inputPeerChannel":
            return ("channel", ip["channel_id"]), ip["access_hash"]
        if t in ("inputPeerUserFromMessage", "inputPeerChannelFromMessage"):
            kind = "user" if t == "inputPeerUserFromMessage" else "channel"
            return (kind, ip.get("user_id", ip.get("channel_id"))), "ctx"
        if t == "inputPeerSelf":
            return ("user", SELF_ID), None
        return None, None

    def collect_entities(self, msgs):
        uids, cids = set(), set()
        for m in msgs:
            for key in ("peer_id", "from_id"):
                p = m.get(key)
                if not p:
                    continue
                if p["_"] == "peerUser":
                    uids.add(p["user_id"])
                elif p["_"] == "peerChat":
                    cids.add(p["chat_id"])
                else:
                    cids.add(p["channel_id"])
        users = [self.st.users[u] for u in sorted(uids) if u in self.st.users]
        chats = [self.st.chats[c] for c in sorted(cids) if c in self.st.chats]
        return users, chats

    def get_dialogs(self, q):
        folder = q.get("folder_id", 0)
        ds = [d for d in self.st.dialogs if d["folder"] == folder]
        top = lambda d: d["messages"][0]  # noqa: E731
        pinned = [d for d in ds if d["pinned"]]
        rest = sorted([d for d in ds if not d["pinned"]], key=lambda d: (top(d)["date"], top(d)["id"]), reverse=True)
        first = q["offset_date"] == 0 and q["offset_id"] == 0
        if first:
            ordered = pinned + rest
        else:
            od, oid = q["offset_date"], q["offset_id"]
            # Like the real server, pinned dialogs may show up again when older.
            allsorted = sorted(ds, key=lambda d: (top(d)["date"], top(d)["id"]), reverse=True)
            ordered = [d for d in allsorted if (top(d)["date"], top(d)["id"]) < (od, oid)]
        limit = q["limit"]
        page = ordered[:limit]
        msgs = [top(d) for d in page]
        users, chats = self.collect_entities(msgs)
        dl = []
        for d in page:
            kind, pid = d["peer"]
            peer = {"user": {"_": "peerUser", "user_id": pid}, "chat": {"_": "peerChat", "chat_id": pid},
                    "channel": {"_": "peerChannel", "channel_id": pid}}[kind]
            dl.append({"_": "dialog", "pinned": d["pinned"] and first, "peer": peer, "top_message": top(d)["id"],
                       "unread_count": d["unread"], "notify_settings": {"_": "peerNotifySettings"}})
        if first and folder == 0 and len(ordered) > 0:
            dl.append({"_": "dialogFolder", "pinned": True,
                       "folder": {"_": "folder", "id": 1, "title": "Archived"},
                       "peer": {"_": "peerUser", "user_id": SELF_ID}, "top_message": 0})
        if len(ordered) <= limit:
            return {"_": "messages.dialogs", "dialogs": dl, "messages": msgs, "chats": chats, "users": users}
        return {"_": "messages.dialogsSlice", "count": len(ds), "dialogs": dl, "messages": msgs,
                "chats": chats, "users": users}

    def get_history(self, q):
        peer, h = self.peer_tuple(q["peer"])
        d = next((d for d in self.st.dialogs if d["peer"] == peer), None)
        if d is None:
            return (400, "PEER_ID_INVALID")
        kind, pid = peer
        if kind == "channel" and h != self.st.chats[pid]["access_hash"]:
            return (400, "CHANNEL_INVALID")
        if kind == "user" and h not in (None, "ctx") and h != self.st.users[pid]["access_hash"]:
            return (400, "PEER_ID_INVALID")
        if peer == ("channel", 600) and self.st.sc.get("private_channel_denied", True):
            return (400, "CHANNEL_PRIVATE")
        msgs = d["messages"]
        if q["offset_id"]:
            msgs = [m for m in msgs if m["id"] < q["offset_id"]]
        limit = q["limit"]
        if self.st.big_history and limit > 4:
            # Response bigger than the client's frame limit.
            pad = "x" * 4000
            page = [dict(m, message=m.get("message", "") + pad + secrets.token_hex(2000)) if m["_"] == "message" else m for m in msgs[:limit]]
            return self.history_result(kind, page, len(msgs) > limit)
        page = msgs[:limit]
        return self.history_result(kind, page, len(msgs) > limit)

    def history_result(self, kind, page, more):
        users, chats = self.collect_entities(page)
        if not more:
            return {"_": "messages.messages", "messages": page, "topics": [], "chats": chats, "users": users}
        if kind == "channel":
            return {"_": "messages.channelMessages", "pts": 1, "count": 1000, "messages": page, "topics": [],
                    "chats": chats, "users": users}
        return {"_": "messages.messagesSlice", "count": 1000, "messages": page, "topics": [], "chats": chats,
                "users": users}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenario", default="{}")
    ap.add_argument("--base", type=int, default=0)
    args = ap.parse_args()
    sc = json.loads(args.scenario)
    socks = []
    base = args.base
    for attempt in range(50):
        if not base:
            base = 20000 + secrets.randbelow(30000)
        try:
            socks = []
            for i in range(1, 6):
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind(("127.0.0.1", base + i))
                s.listen(8)
                socks.append(s)
            break
        except OSError:
            for s in socks:
                s.close()
            base = 0
    st = State(sc, base)

    def acceptor(sock, dc):
        while True:
            try:
                c, _ = sock.accept()
            except OSError:
                return
            c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            Connection(st, c, dc).start()

    for i, s in enumerate(socks, start=1):
        threading.Thread(target=acceptor, args=(s, i), daemon=True).start()
    print(f"READY base={base} n={st.n:0512x}", flush=True)
    for line in sys.stdin:
        cmd = line.strip()
        if cmd == "quit":
            break
        if cmd == "scan":
            with LOCK:
                conns = list(st.conns.values())
            for c in conns:
                c.push_scan()
        elif cmd == "revoke":
            with LOCK:
                st.authorized.clear()
        elif cmd == "drop_keys":
            with LOCK:
                st.keys.clear()
                st.authorized.clear()
        elif cmd == "calls":
            with LOCK:
                print("CALLS " + json.dumps(st.calls), flush=True)
    os._exit(0)


if __name__ == "__main__":
    main()
