#!/usr/bin/env python3
"""TL schema -> compact C++ decoding tables for esp32-tgreader.

Reads mtproto.tl and api.tl, keeps only constructors reachable from the root
types the library actually decodes (spec, appendix A), and writes:

  tl_gen.h   - constructor/method ids, per-constructor field indices
  tl_gen.cpp - tables used by the generic decoder (src/tl/decoder.cpp)

Ids for every constructor and method are emitted as constexpr constants (they
cost nothing in flash); decoding tables are emitted only for the pruned set.
"""
import argparse
import os
import re
import sys

PRIMS = {"int": "Int", "long": "Long", "double": "Double", "int128": "Int128",
         "int256": "Int256", "string": "String", "bytes": "String", "Bool": "Bool",
         "true": "True", "#": "Flags"}

CPP_KEYWORDS = {
    "alignas", "alignof", "and", "asm", "auto", "bool", "break", "case", "catch",
    "char", "class", "const", "continue", "default", "delete", "do", "double",
    "else", "enum", "explicit", "export", "extern", "false", "float", "for",
    "friend", "goto", "if", "inline", "int", "long", "mutable", "namespace", "new",
    "noexcept", "not", "nullptr", "operator", "or", "private", "protected", "public",
    "register", "return", "short", "signed", "sizeof", "static", "struct", "switch",
    "template", "this", "throw", "true", "try", "typedef", "typeid", "typename",
    "union", "unsigned", "using", "virtual", "void", "volatile", "while", "xor",
}

LINE_RE = re.compile(r"^([a-zA-Z0-9_.]+)#([0-9a-f]+)\s*(.*?)\s*=\s*([^;]+);")


class Ctor:
    def __init__(self, name, cid, params, result, is_func):
        self.name, self.id, self.params, self.result, self.is_func = name, cid, params, result, is_func


def parse(paths):
    ctors, funcs = [], []
    for path in paths:
        is_func = False
        with open(path, encoding="utf-8") as fh:
            for raw in fh:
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
                if not m:
                    continue
                name, cid, pstr, result = m.group(1), int(m.group(2), 16), m.group(3), m.group(4).strip()
                if name == "vector":
                    continue  # built-in, handled by the decoder
                params = []
                for tok in pstr.split():
                    if tok.startswith("{"):
                        continue  # generic declaration {X:Type}
                    pname, ptype = tok.split(":", 1)
                    params.append((pname, ptype))
                c = Ctor(name, cid, params, result, is_func)
                (funcs if is_func else ctors).append(c)
    return ctors, funcs


def split_flag(ptype):
    m = re.match(r"^([a-zA-Z0-9_]+)\.(\d+)\?(.+)$", ptype)
    if m:
        return m.group(1), int(m.group(2)), m.group(3)
    return None, None, ptype


def ident(name):
    s = name.replace(".", "_")
    return s + "_" if s in CPP_KEYWORDS else s


# Boxed types the library decodes (spec, appendix A). Running the script with no
# arguments regenerates the committed tables; CI checks that they are in sync.
DEFAULT_ROOTS = ",".join([
    "ResPQ", "Server_DH_Params", "Server_DH_inner_data", "Set_client_DH_params_answer",
    "MsgsAck", "BadMsgNotification", "MsgsStateReq", "MsgsStateInfo", "MsgsAllInfo",
    "MsgDetailedInfo", "MsgResendReq", "RpcError", "RpcDropAnswer", "FutureSalts", "Pong",
    "DestroySessionRes", "NewSession", "Config", "auth.LoginToken", "auth.Authorization",
    "account.Password", "auth.LoggedOut", "messages.Dialogs", "messages.Messages",
    "Updates", "User", "Bool",
])


def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    lib = os.path.join(root, "components", "tgreader")
    ap = argparse.ArgumentParser()
    ap.add_argument("--schema", nargs="+",
                    default=[os.path.join(lib, "schema", "mtproto.tl"),
                             os.path.join(lib, "schema", "api.tl")])
    ap.add_argument("--roots", default=DEFAULT_ROOTS, help="comma separated boxed type names")
    ap.add_argument("--out-h", default=os.path.join(lib, "src", "tl", "gen", "tl_gen.h"))
    ap.add_argument("--out-cpp", default=os.path.join(lib, "src", "tl", "gen", "tl_gen.cpp"))
    args = ap.parse_args()

    ctors, funcs = parse(args.schema)
    layer = 0
    for p in args.schema:
        with open(p, encoding="utf-8") as fh:
            for line in fh:
                m = re.match(r"//\s*LAYER\s+(\d+)", line)
                if m:
                    layer = int(m.group(1))

    by_name = {}
    by_type = {}
    seen_ids = {}
    for c in ctors:
        if c.id in seen_ids and seen_ids[c.id] != c.name:
            sys.exit(f"duplicate id {c.id:08x}: {c.name} / {seen_ids[c.id]}")
        if c.name in by_name:
            continue
        seen_ids[c.id] = c.name
        by_name[c.name] = c
        by_type.setdefault(c.result, []).append(c)

    # ---- reachability -------------------------------------------------
    keep_types, keep_ctors = set(), set()
    stack = [t.strip() for t in args.roots.split(",") if t.strip()]

    def visit_type_expr(t):
        _, _, t = split_flag(t)
        if t in PRIMS or t.startswith("!") or len(t) == 1:
            return
        m = re.match(r"^[Vv]ector<(.+)>$", t)
        if m:
            visit_type_expr(m.group(1))
            return
        if t.startswith("%"):
            t = t[1:]
        last = t.split(".")[-1]
        if last[:1].islower():
            c = by_name.get(t)
            if c is None:
                sys.exit(f"unknown bare constructor {t}")
            if c.name not in keep_ctors:
                keep_ctors.add(c.name)
                for _, pt in c.params:
                    visit_type_expr(pt)
            return
        stack.append(t)

    while stack:
        t = stack.pop()
        if t in keep_types:
            continue
        if t not in by_type:
            sys.exit(f"unknown type {t}")
        keep_types.add(t)
        for c in by_type[t]:
            keep_ctors.add(c.name)
            for _, pt in c.params:
                visit_type_expr(pt)

    kept = sorted((by_name[n] for n in keep_ctors), key=lambda c: c.id)
    type_names = sorted(keep_types | {by_name[n].result for n in keep_ctors})
    type_index = {t: i for i, t in enumerate(type_names)}
    ctor_index = {c.name: i for i, c in enumerate(kept)}

    # ---- type descriptors --------------------------------------------
    descs, desc_index = [], {}

    def desc(t):
        if t in PRIMS:
            key = (PRIMS[t], 0)
        elif t.startswith("!") or (len(t) == 1 and t.isupper()):
            key = ("Any", 0)
        else:
            m = re.match(r"^Vector<(.+)>$", t)
            mb = re.match(r"^vector<(.+)>$", t)
            if m:
                key = ("Vector", desc(m.group(1)))
            elif mb:
                key = ("BareVector", desc(mb.group(1)))
            else:
                bare = t.startswith("%")
                tt = t[1:] if bare else t
                last = tt.split(".")[-1]
                if bare:
                    cands = by_type.get(tt, [])
                    if len(cands) != 1:
                        sys.exit(f"bare type {t} must have one ctor")
                    key = ("Bare", ctor_index[cands[0].name])
                elif last[:1].islower():
                    key = ("Bare", ctor_index[tt])
                else:
                    key = ("Boxed", type_index[tt])
        if key not in desc_index:
            desc_index[key] = len(descs)
            descs.append(key)
        return desc_index[key]

    params_out = []
    ctor_rows = []
    for c in kept:
        start = len(params_out)
        names = [p[0] for p in c.params]
        for pname, ptype in c.params:
            ff, bit, base = split_flag(ptype)
            fidx = names.index(ff) if ff else 255
            params_out.append((desc(base), fidx, bit or 0, pname))
        ctor_rows.append((c, start, len(c.params)))

    if len(params_out) > 65535 or len(descs) > 65535:
        sys.exit("tables too large")

    # ---- header -------------------------------------------------------
    h = []
    h.append("// Generated by tools/tlgen.py from the TL schema. Do not edit.")
    h.append("#pragma once")
    h.append("#include <cstdint>")
    h.append("")
    h.append("namespace tgr::tl {")
    h.append(f"constexpr int32_t kLayer = {layer};")
    h.append("")
    h.append("namespace id {")
    for c in sorted(by_name.values(), key=lambda c: c.name):
        h.append(f"constexpr uint32_t {ident(c.name)} = 0x{c.id:08x}u;")
    h.append("}  // namespace id")
    h.append("")
    h.append("namespace fn {")
    seen_f = set()
    for f in sorted(funcs, key=lambda c: c.name):
        if f.name in seen_f:
            continue
        seen_f.add(f.name)
        h.append(f"constexpr uint32_t {ident(f.name)} = 0x{f.id:08x}u;")
    h.append("}  // namespace fn")
    h.append("")
    h.append("// Field indices of kept constructors: tl::f::<ctor>::<field>.")
    h.append("namespace f {")
    for c in kept:
        if not c.params:
            continue
        h.append(f"namespace {ident(c.name)} {{")
        for i, (pname, _) in enumerate(c.params):
            h.append(f"constexpr uint16_t {ident(pname)} = {i};")
        h.append("}")
    h.append("}  // namespace f")
    h.append("")
    h.append("enum class DescKind : uint8_t { Int, Long, Double, Int128, Int256, String, Bool, True,")
    h.append("                                Flags, Boxed, Bare, Vector, BareVector, Any };")
    h.append("struct TypeDesc { DescKind kind; uint16_t arg; };")
    h.append("struct ParamDesc { uint16_t desc; uint8_t flagField; uint8_t flagBit; };")
    h.append("struct CtorDesc { uint32_t id; uint16_t type; uint16_t paramStart; uint8_t paramCount; };")
    h.append("")
    h.append(f"constexpr uint16_t kCtorCount = {len(kept)};")
    h.append(f"constexpr uint16_t kTypeCount = {len(type_names)};")
    h.append("extern const CtorDesc kCtors[kCtorCount];  // sorted by id")
    h.append("extern const ParamDesc kParams[];")
    h.append("extern const TypeDesc kDescs[];")
    h.append("const char* ctorName(uint16_t ctorIndex);")
    h.append("const char* paramName(uint16_t paramIndex);")
    h.append("const char* typeName(uint16_t typeIndex);")
    h.append("")
    h.append("namespace type {")
    for t, i in type_index.items():
        h.append(f"constexpr uint16_t {ident(t)} = {i};")
    h.append("}  // namespace type")
    h.append("}  // namespace tgr::tl")

    # ---- tables -------------------------------------------------------
    o = []
    o.append("// Generated by tools/tlgen.py from the TL schema. Do not edit.")
    o.append('#include "tl_gen.h"')
    o.append("")
    o.append("namespace tgr::tl {")
    o.append("const CtorDesc kCtors[kCtorCount] = {")
    for c, start, n in ctor_rows:
        o.append(f"  {{0x{c.id:08x}u, {type_index[c.result]}, {start}, {n}}},  // {c.name}")
    o.append("};")
    o.append("const ParamDesc kParams[] = {")
    for d, ff, bit, _ in params_out:
        o.append(f"  {{{d}, {ff}, {bit}}},")
    if not params_out:
        o.append("  {0, 0, 0},")
    o.append("};")
    o.append("const TypeDesc kDescs[] = {")
    for kind, arg in descs:
        o.append(f"  {{DescKind::{kind}, {arg}}},")
    o.append("};")
    o.append("")
    o.append("#ifdef TGR_TL_NAMES")
    o.append("static const char* const kCtorNames[] = {")
    o.append(",\n".join(f'  "{c.name}"' for c, _, _ in ctor_rows))
    o.append("};")
    o.append("static const char* const kParamNames[] = {")
    o.append(",\n".join(f'  "{p[3]}"' for p in params_out) or '  ""')
    o.append("};")
    o.append("static const char* const kTypeNames[] = {")
    o.append(",\n".join(f'  "{t}"' for t in type_names))
    o.append("};")
    o.append("const char* ctorName(uint16_t i) { return i < kCtorCount ? kCtorNames[i] : \"?\"; }")
    o.append("const char* paramName(uint16_t i) { return kParamNames[i]; }")
    o.append("const char* typeName(uint16_t i) { return i < kTypeCount ? kTypeNames[i] : \"?\"; }")
    o.append("#else")
    o.append("const char* ctorName(uint16_t) { return \"?\"; }")
    o.append("const char* paramName(uint16_t) { return \"?\"; }")
    o.append("const char* typeName(uint16_t) { return \"?\"; }")
    o.append("#endif")
    o.append("}  // namespace tgr::tl")

    with open(args.out_h, "w", encoding="utf-8") as fh:
        fh.write("\n".join(h) + "\n")
    with open(args.out_cpp, "w", encoding="utf-8") as fh:
        fh.write("\n".join(o) + "\n")
    print(f"tlgen: layer {layer}, {len(kept)} ctors, {len(type_names)} types, "
          f"{len(params_out)} params, {len(descs)} descs", file=sys.stderr)


if __name__ == "__main__":
    main()
