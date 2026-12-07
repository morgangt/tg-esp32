#!/usr/bin/env python3
"""Generates seed corpora for the fuzz targets from the TL schema."""
import gzip
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests", "fake_server"))
from tlschema import Schema  # noqa: E402

S = Schema([os.path.join(ROOT, "components/tgreader/schema", f) for f in ("mtproto.tl", "api.tl")])
OUT = os.path.join(ROOT, "fuzz", "corpus")


def put(sub, name, data):
    os.makedirs(os.path.join(OUT, sub), exist_ok=True)
    with open(os.path.join(OUT, sub, name), "wb") as f:
        f.write(data)


user = {"_": "user", "id": 10, "access_hash": 1010, "first_name": "Bob", "last_name": "B", "username": "bob"}
minuser = {"_": "user", "min": True, "id": 11, "first_name": "Min"}
chan = {"_": "channel", "megagroup": True, "id": 500, "access_hash": 5005, "title": "Group",
        "photo": {"_": "chatPhotoEmpty"}, "date": 1700000000}
chat = {"_": "chat", "id": 7, "title": "Basic", "photo": {"_": "chatPhotoEmpty"}, "participants_count": 3,
        "date": 1700000000, "version": 1}
text = "Привет 😀 **мир** https://example.org"
ents = [{"_": "messageEntityBold", "offset": 10, "length": 5},
        {"_": "messageEntityTextUrl", "offset": 0, "length": 6, "url": "https://t.me"},
        {"_": "messageEntitySpoiler", "offset": 7, "length": 2},
        {"_": "messageEntityUrl", "offset": 17, "length": 19}]
msg = {"_": "message", "out": True, "id": 77, "from_id": {"_": "peerUser", "user_id": 11},
       "peer_id": {"_": "peerChannel", "channel_id": 500}, "date": 1700000100, "message": text,
       "entities": ents, "reply_to": {"_": "messageReplyHeader", "reply_to_msg_id": 70, "quote_text": "q"},
       "fwd_from": {"_": "messageFwdHeader", "from_name": "Someone", "date": 1690000000},
       "media": {"_": "messageMediaPhoto", "spoiler": True}, "post_author": "Admin", "edit_date": 1700000200}
svc = {"_": "messageService", "id": 78, "peer_id": {"_": "peerChat", "chat_id": 7},
       "from_id": {"_": "peerUser", "user_id": 10}, "date": 1700000300,
       "action": {"_": "messageActionChatAddUser", "users": [10, 11]}}
poll = {"_": "message", "id": 79, "peer_id": {"_": "peerUser", "user_id": 10}, "date": 1700000400, "message": "",
        "media": {"_": "messageMediaWebPage", "webpage": {"_": "webPage", "id": 1, "url": "https://x.org",
                                                          "display_url": "x.org", "hash": 0, "title": "X"}}}
slice_ = {"_": "messages.messagesSlice", "count": 1000, "messages": [msg, svc, poll, {"_": "messageEmpty", "id": 5}],
          "chats": [chan, chat], "users": [user, minuser]}

put("tl", "slice", S.encode(slice_))
put("tl", "msg", S.encode(msg))
put("tl", "svc", S.encode(svc))
put("tl", "ttl_overflow", S.encode(dict(svc, ttl_period=0x7FFFFFFF)))  # regression: date + ttl overflow
put("tl", "users", struct.pack("<II", 0x1CB5C415, 2) + S.encode(user) + S.encode(minuser))
put("tl", "config_like", S.encode({"_": "auth.loginToken", "expires": 1700000000, "token": b"\x01" * 32}))
put("tl", "dialogs", S.encode({"_": "messages.dialogsSlice", "count": 3, "dialogs": [
    {"_": "dialog", "pinned": True, "peer": {"_": "peerChannel", "channel_id": 500}, "top_message": 77,
     "read_inbox_max_id": 0, "read_outbox_max_id": 0, "unread_count": 2, "unread_mentions_count": 0,
     "unread_reactions_count": 0, "notify_settings": {"_": "peerNotifySettings"}}],
    "messages": [msg], "chats": [chan], "users": [user, minuser]}))

big = ("абв😀" * 2000).encode()
put("inflate", "gzip", gzip.compress(big))
import zlib  # noqa: E402
put("inflate", "zlib", zlib.compress(big))
put("inflate", "slice_gz", gzip.compress(S.encode(slice_)))

for i, (o, l, t) in enumerate([(3, 1, "А😀Б"), (0, 2, "😀"), (1, 1, "😀"), (0, 100, "abc"), (5, 3, text)]):
    put("entities", f"e{i}", struct.pack("<ii", o, l) + t.encode())
print("corpus written to", OUT)
