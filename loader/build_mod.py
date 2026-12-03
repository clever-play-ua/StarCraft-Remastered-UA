"""Build the file overlay for the SC:R UA loader (scr_loader.dll).

The game reads string tables from `locales/<lang>/Assets/rez/<name>.json` (a list of {"id","Key","Value"}); the
`.xml` twins are unused. Some mod tables exist only as `.xml`, and samase merged every mod table into the game's own
table ("Merging string table with default game data"). This script does the same once, ahead of time:

  overlay/locales/enUS/Assets/rez/<name>.json, for every string table the mod has (.json or .xml) =
             the game's table with the mod's values put in (game order kept; mod keys the game does not have
             are appended). The loader looks in overlay/ first, then in the mod folder.

Escapes: game JSON values hold the control codes as the 6-character text `\\u0004` (the string engine expands them).
The XML twins hold the same codes as `\\4` (decimal, C-escaped). XML -> JSON: `\\N` -> `\\u%04X`. Validated by
converting the game's own RC3.xml / stat_txt.xml and comparing with its RC3.json / stat_txt.json (--selftest).

Usage:
  python build_mod.py <StarCraft install> <mod dir> <overlay out dir> [--lang enUS]
  python build_mod.py <StarCraft install> [<mod dir>] --selftest
"""
import argparse
import json
import os
import re
import shutil
import sys
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.join(HERE, "tools")
sys.path.insert(0, TOOLS)
from casc import Casc  # noqa: E402  (copy of war3-campaign-localization/tools/casc.py)

BS = "\\"
# a run of backslashes and what follows it: digits (a control code), or one other character
XML_ESC = re.compile(r"(\\+)([0-9]{1,3}|.)", re.S)
ENTITIES = (("&lt;", "<"), ("&gt;", ">"), ("&quot;", '"'), ("&apos;", "'"), ("&amp;", "&"))


def read_text(data):
    return data.decode("utf-8-sig")


def xml_value_to_json(v):
    """Mod XML value (after XML decoding) -> the value as it stands in the game's JSON after json.loads.

    Game JSON values are text with escape tokens: `\\u0004` = control code 4, `\\n` = line break, `\\\\` = one
    backslash. The mod XML files mix one and two backslashes for the same token (`\\4`, `\\\\4`, `\\n`, `\\\\n`) and
    sometimes have entities encoded twice (`&amp;gt;`). Normalisation:
      backslashes + digits  -> `\\u%04X` (decimal code, `\\027` = Esc)
      backslashes + n       -> `\\n`
      backslashes + "       -> `"`
      2k backslashes + c    -> k backslashes + c (k >= 1); 1 backslash + c -> kept
      raw CR LF / LF        -> `\\n`; other raw control chars -> `\\u%04X`
      leftover entities     -> decoded once more
    """
    v = v or ""
    while True:                                       # entities, also twice-encoded ones (&amp;lt;)
        before = v
        for a, b in ENTITIES:
            v = v.replace(a, b)
        if v == before:
            break

    def esc(m):
        n, c = len(m.group(1)), m.group(2)
        if c.isdigit():
            return BS + "u%04X" % int(c)
        if c == "n":
            return BS + "n"
        if c == '"':
            return '"'
        return BS * max(1, n // 2) + c
    v = XML_ESC.sub(esc, v)
    v = v.replace("\r\n", "\n").replace("\n", BS + "n")
    return "".join(BS + "u%04X" % ord(ch) if ord(ch) < 32 else ch for ch in v)


def parse_xml_table(text):
    """Regex instead of an XML parser: some files contain raw control characters (not well-formed XML)."""
    out = []
    for m in re.finditer(r"<id>(.*?)</id>\s*<value>(.*?)</value>", text, re.S):
        out.append((m.group(1).strip(), xml_value_to_json(m.group(2))))
    return out


CODE = re.compile(re.escape(BS) + r"u00[01][0-9A-Fa-f]")


def code_signature(v):
    """Control codes of a value, for comparing a translation with the original (hotkeys, colours)."""
    return sorted(CODE.findall(v.upper().replace(BS + "U", BS + "u")))


def parse_json_table(text):
    return [(e.get("Key", e.get("id")), e["Value"]) for e in json.loads(text)]


def merge(game_entries, mod_pairs):
    """game_entries: list of dicts (game JSON). Returns (new list, replaced, added)."""
    mod = dict(mod_pairs)
    out, seen, replaced = [], set(), 0
    for e in game_entries:
        k = e.get("Key", e.get("id"))
        seen.add(k)
        if k in mod and mod[k] != e["Value"]:
            e = dict(e, Value=mod[k])
            replaced += 1
        out.append(e)
    added = [k for k, _ in mod_pairs if k not in seen]
    for k in added:
        out.append({"id": k, "Key": k, "Value": mod[k]})
    return out, replaced, len(added)


def dump_json(entries, had_bom):
    s = json.dumps(entries, ensure_ascii=False, indent=2)
    return (b"\xef\xbb\xbf" if had_bom else b"") + s.encode("utf-8")


def selftest(casc, mod, lang):
    """1) the game's own RC3.xml (double-escaped twin) must convert to exactly its RC3.json;
    2) every mod table: control codes per string compared with the game's string (hotkeys/colours should match)."""
    base = "locales/enUS/Assets/rez/RC3"
    jd = dict(parse_json_table(read_text(casc.get(base + ".json"))))
    xd = dict(parse_xml_table(read_text(casc.get(base + ".xml"))))
    diff = [k for k in jd if jd[k] != xd.get(k)]
    print("game RC3.xml -> json: %d strings, %d differ" % (len(jd), len(diff)))
    for k in diff[:5]:
        print("   %s\n     json %r\n     xml  %r" % (k, jd[k], xd.get(k)))
    ok = not diff
    if not mod:
        return ok
    mod_rez = os.path.join(mod, "locales", "enUS", "Assets", "rez")
    for fn in sorted(os.listdir(mod_rez)):
        stem, ext = os.path.splitext(fn)
        if ext.lower() not in (".json", ".xml") or fn.lower().endswith(".ui.json"):
            continue
        p = "locales/%s/Assets/rez/%s.json" % (lang, stem)
        if not casc.has(p):
            continue
        game = dict(parse_json_table(read_text(casc.get(p))))
        text = read_text(open(os.path.join(mod_rez, fn), "rb").read())
        pairs = parse_json_table(text) if ext.lower() == ".json" else parse_xml_table(text)
        bad = [(k, v) for k, v in pairs if k in game and code_signature(v) != code_signature(game[k])]
        stray = [(k, v) for k, v in pairs if re.search(r"\\(?![un\\]|u[0-9A-Fa-f]{4})|&[a-z]+;", v)]
        print("%-16s %4d strings, control codes differ from the game in %d, odd escapes/entities in %d" % (
            fn, len(pairs), len(bad), len(stray)))
        for k, v in (bad[:3] + stray[:3]):
            print("   %s\n     game %r\n     mod  %r" % (k, game.get(k), v))
    return ok


def build(casc, mod, out, lang):
    """Writes ONLY the merged string tables into <out>; the loader looks in <out> first, then in <mod>."""
    if os.path.exists(out):
        shutil.rmtree(out)
    rez_rel = "locales/%s/Assets/rez" % lang
    mod_rez = os.path.join(mod, "locales", "enUS", "Assets", "rez")
    out_rez = os.path.join(out, "locales", "enUS", "Assets", "rez")
    os.makedirs(out_rez)
    names = {}
    for fn in os.listdir(mod_rez):
        stem, ext = os.path.splitext(fn)
        if ext.lower() in (".json", ".xml") and not fn.lower().endswith(".ui.json"):
            names.setdefault(stem.lower(), {})[ext.lower()] = fn
    for key, files in sorted(names.items()):
        stem = os.path.splitext(files.get(".json") or files[".xml"])[0]
        game_path = None
        for cand in (stem, key):
            p = "%s/%s.json" % (rez_rel, cand)
            if casc.has(p):
                game_path = p
                break
        if game_path is None:
            print("%-14s no game table %s/%s.json, kept as is" % (stem, rez_rel, stem))
            continue
        raw = casc.get(game_path)
        game = json.loads(read_text(raw))
        if not isinstance(game, list) or (game and "Value" not in game[0]):   # [] (tips.json) is fine
            print("%-14s game file is not a string table, kept as is" % stem)
            continue
        src = files.get(".json") or files[".xml"]
        text = read_text(open(os.path.join(mod_rez, src), "rb").read())
        pairs = parse_json_table(text) if src.lower().endswith(".json") else parse_xml_table(text)
        merged, replaced, added = merge(game, pairs)
        game_name = os.path.basename(game_path)
        open(os.path.join(out_rez, game_name), "wb").write(dump_json(merged, raw.startswith(b"\xef\xbb\xbf")))
        left = [k for k, v in pairs if re.search(r"&[a-z]+;", v)]
        print("%-14s from %-14s -> %s: %d game strings, %d replaced, %d added%s" % (
            stem, src, game_name, len(game), replaced, added, ", entities left: %s" % left if left else ""))


class CascGame:
    def __init__(self, install):
        self.c = Casc(install)
        self.paths = {p.lower(): p for p in self.c.root()}

    def has(self, p):
        return p.lower() in self.paths

    def get(self, p):
        return self.c.get(self.paths[p.lower()])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("install")
    ap.add_argument("mod", nargs="?")
    ap.add_argument("out", nargs="?")
    ap.add_argument("--lang", default="enUS", help="game text language whose tables are the merge base")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    casc = CascGame(a.install)
    if a.selftest:
        sys.exit(0 if selftest(casc, a.mod, a.lang) else 1)
    build(casc, a.mod, a.out, a.lang)


if __name__ == "__main__":
    main()
