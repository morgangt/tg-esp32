"""Generic TL encoder/decoder driven by the schema files (test tooling only).

Objects are dicts: {"_": "constructorName", "field": value, ...}.
Flags are computed from the presence of optional fields; `true` flags are set
when the value is truthy. Missing required primitive fields default to zero /
empty values so fixtures stay short.
"""
import re
import struct

LINE_RE = re.compile(r"^([a-zA-Z0-9_.]+)#([0-9a-f]+)\s*(.*?)\s*=\s*([^;]+);")
VECTOR_ID = 0x1CB5C415
BOOL_TRUE = 0x997275B5
BOOL_FALSE = 0xBC799737


class Ctor:
    def __init__(self, name, cid, params, result, is_func):
        self.name, self.id, self.params, self.result, self.is_func = name, cid, params, result, is_func


class Schema:
    def __init__(self, paths):
        self.by_name = {}
        self.by_id = {}
        self.by_type = {}
        for path in paths:
            is_func = False
            for raw in open(path, encoding="utf-8"):
                line = raw.strip()
                if not line or line.startswith("//"):
                    continue
                if line == "---functions---":
                    is_func = True
                    continue
                if line == "---types---":
                    is_func = False
                    continue
                m = LINE_RE.match(line)
                if not m or m.group(1) == "vector":
                    continue
                params = []
                for tok in m.group(3).split():
                    if tok.startswith("{"):
                        continue
                    n, t = tok.split(":", 1)
                    params.append((n, t))
                c = Ctor(m.group(1), int(m.group(2), 16), params, m.group(4).strip(), is_func)
                key = ("f:" if is_func else "") + c.name
                if key in self.by_name:
                    continue
                self.by_name[key] = c
                self.by_id.setdefault(c.id, c)
                if not is_func:
                    self.by_type.setdefault(c.result, []).append(c)

    def ctor(self, name):
        return self.by_name.get(name) or self.by_name["f:" + name]

    # ------------------------------------------------------------ encode
    def encode(self, obj):
        c = self.ctor(obj["_"])
        return struct.pack("<I", c.id) + self._encode_fields(c, obj)

    def _encode_fields(self, c, obj):
        out = b""
        flag_values = {}
        for pname, ptype in c.params:
            m = re.match(r"^(\w+)\.(\d+)\?(.+)$", ptype)
            if m:
                ff, bit, base = m.group(1), int(m.group(2)), m.group(3)
                v = obj.get(pname)
                present = bool(v) if base == "true" else v is not None
                if present:
                    flag_values[ff] = flag_values.get(ff, 0) | (1 << bit)
        for pname, ptype in c.params:
            if ptype == "#":
                out += struct.pack("<I", flag_values.get(pname, 0))
                continue
            m = re.match(r"^(\w+)\.(\d+)\?(.+)$", ptype)
            if m:
                base = m.group(3)
                v = obj.get(pname)
                if base == "true" or v is None:
                    continue
                out += self._encode_value(base, v)
            else:
                out += self._encode_value(ptype, obj.get(pname))
        return out

    def _encode_value(self, t, v):
        if t == "int":
            return struct.pack("<i", v or 0)
        if t == "long":
            v = v or 0
            if v >= 1 << 63:
                v -= 1 << 64
            return struct.pack("<q", v)
        if t == "double":
            return struct.pack("<d", v or 0.0)
        if t in ("int128", "int256"):
            n = 16 if t == "int128" else 32
            return (v or b"\0" * n)[:n]
        if t in ("string", "bytes"):
            if v is None:
                v = b""
            if isinstance(v, str):
                v = v.encode("utf-8")
            return tl_bytes(v)
        if t == "Bool":
            return struct.pack("<I", BOOL_TRUE if v else BOOL_FALSE)
        if t.startswith("!") or len(t) == 1:
            return v if isinstance(v, (bytes, bytearray)) else self.encode(v)
        m = re.match(r"^([Vv])ector<(.+)>$", t)
        if m:
            items = v or []
            out = b"" if m.group(1) == "v" else struct.pack("<I", VECTOR_ID)
            out += struct.pack("<I", len(items))
            for it in items:
                out += self._encode_value(m.group(2), it)
            return out
        bare = t.startswith("%")
        tt = t[1:] if bare else t
        if bare or tt.split(".")[-1][:1].islower():
            c = self.by_name[tt] if not bare else self.by_type[tt][0]
            return self._encode_fields(c, v)
        if v is None:
            raise ValueError(f"missing boxed value of type {t}")
        c = self.ctor(v["_"])
        if c.result != tt:
            raise ValueError(f"{v['_']} is not of type {tt}")
        return self.encode(v)

    # ------------------------------------------------------------ decode
    def decode(self, data, pos=0):
        cid = struct.unpack_from("<I", data, pos)[0]
        pos += 4
        c = self.by_id.get(cid)
        if c is None:
            raise ValueError(f"unknown constructor {cid:08x}")
        return self._decode_fields(c, data, pos)

    def _decode_fields(self, c, data, pos):
        obj = {"_": c.name}
        for pname, ptype in c.params:
            m = re.match(r"^(\w+)\.(\d+)\?(.+)$", ptype)
            if m:
                ff, bit, base = m.group(1), int(m.group(2)), m.group(3)
                if not (obj.get(ff, 0) >> bit) & 1:
                    continue
                if base == "true":
                    obj[pname] = True
                    continue
                ptype = base
            if ptype == "#":
                obj[pname] = struct.unpack_from("<I", data, pos)[0]
                pos += 4
                continue
            obj[pname], pos = self._decode_value(ptype, data, pos)
        return obj, pos

    def _decode_value(self, t, data, pos):
        if t == "int":
            return struct.unpack_from("<i", data, pos)[0], pos + 4
        if t == "long":
            return struct.unpack_from("<q", data, pos)[0], pos + 8
        if t == "double":
            return struct.unpack_from("<d", data, pos)[0], pos + 8
        if t == "int128":
            return bytes(data[pos:pos + 16]), pos + 16
        if t == "int256":
            return bytes(data[pos:pos + 32]), pos + 32
        if t in ("string", "bytes"):
            return read_tl_bytes(data, pos)
        if t == "Bool":
            v = struct.unpack_from("<I", data, pos)[0]
            return v == BOOL_TRUE, pos + 4
        if t.startswith("!") or len(t) == 1:
            return self.decode(data, pos)
        m = re.match(r"^([Vv])ector<(.+)>$", t)
        if m:
            if m.group(1) == "V":
                pos += 4
            n = struct.unpack_from("<I", data, pos)[0]
            pos += 4
            items = []
            for _ in range(n):
                v, pos = self._decode_value(m.group(2), data, pos)
                items.append(v)
            return items, pos
        bare = t.startswith("%")
        tt = t[1:] if bare else t
        if bare or tt.split(".")[-1][:1].islower():
            c = self.by_name[tt] if not bare else self.by_type[tt][0]
            return self._decode_fields(c, data, pos)
        return self.decode(data, pos)


def tl_bytes(b):
    n = len(b)
    if n < 254:
        out = bytes([n]) + b
    else:
        out = bytes([254]) + n.to_bytes(3, "little") + b
    return out + b"\0" * ((-len(out)) % 4)


def read_tl_bytes(data, pos):
    n = data[pos]
    if n == 254:
        n = int.from_bytes(data[pos + 1:pos + 4], "little")
        start = pos + 4
    else:
        start = pos + 1
    end = start + n
    total = end - pos
    return bytes(data[start:end]), pos + total + ((-total) % 4)
