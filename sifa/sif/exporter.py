"""Write fixed scripts back into a copy of the SIF."""
import codecs
import re
import xml.etree.ElementTree as ET

from .loader import parse_bytes


# Safe SIF export: patch only the SCRIPT values in the original text
class ExportError(Exception):
    pass


_TAG_NAME = re.compile(r"[^\s/>=<\"']+")


_ATTR = re.compile(r"""\s*([^\s=/>]+)\s*=\s*(["'])""")


def scan_tags(text):
    """Start tags in document order: [{'name', 'attrs': {attr: (value_start, value_end, quote)}}].
    Works on the raw text so everything else in the file can stay byte-for-byte identical."""
    tags, i, n = [], 0, len(text)
    while True:
        i = text.find("<", i)
        if i < 0:
            break
        if text.startswith("<!--", i):
            j = text.find("-->", i + 4); i = n if j < 0 else j + 3; continue
        if text.startswith("<![CDATA[", i):
            j = text.find("]]>", i); i = n if j < 0 else j + 3; continue
        if text.startswith("<?", i):
            j = text.find("?>", i); i = n if j < 0 else j + 2; continue
        if text.startswith("<!", i):                         # DOCTYPE, possibly with an internal subset
            j = text.find(">", i)
            b = text.find("[", i, j if j >= 0 else n)
            if b >= 0:
                e = text.find("]", b)
                j = text.find(">", e if e >= 0 else b)
            i = n if j < 0 else j + 1; continue
        if text.startswith("</", i):
            j = text.find(">", i); i = n if j < 0 else j + 1; continue
        m = _TAG_NAME.match(text, i + 1)
        if not m:
            raise ExportError("Unexpected '<' at offset %d" % i)
        attrs, k = {}, m.end()
        while True:
            am = _ATTR.match(text, k)
            if not am:
                break
            q, vs = am.group(2), am.end()
            ve = text.find(q, vs)
            if ve < 0:
                raise ExportError("Unterminated attribute value near offset %d" % vs)
            attrs[am.group(1)] = (vs, ve, q)
            k = ve + 1
        while k < n and text[k].isspace():
            k += 1
        if text.startswith("/>", k):
            k += 2
        elif text.startswith(">", k):
            k += 1
        else:
            raise ExportError("Malformed tag near offset %d" % k)
        tags.append({"name": m.group(), "attrs": attrs})
        i = k
    return tags


def _decode(raw):
    if raw.startswith(codecs.BOM_UTF8):
        return raw[len(codecs.BOM_UTF8):].decode("utf-8"), "utf-8", True
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        raise ExportError("UTF-16 encoded SIF files are not supported for export.")
    m = re.match(rb"""\s*<\?xml[^>]*?encoding\s*=\s*["']([\w.:-]+)["']""", raw)
    enc = m.group(1).decode("ascii") if m else "utf-8"
    try:
        return raw.decode(enc), enc, False
    except (LookupError, UnicodeDecodeError) as ex:
        raise ExportError("Cannot decode the file as %s: %s" % (enc, ex))


def detect_style(text, tags):
    """How does this file escape things inside SCRIPT values? New values are written the same way."""
    blob = "\x00".join(text[vs:ve] for t in tags for nm, (vs, ve, _q) in t["attrs"].items() if nm == "SCRIPT")
    c = blob.count
    options = [("&#13;&#10;", c("&#13;&#10;")), ("&#xD;&#xA;", c("&#xD;&#xA;")), ("&#xd;&#xa;", c("&#xd;&#xa;")),
               ("&#10;", c("&#10;") - c("&#13;&#10;")), ("&#xA;", c("&#xA;") - c("&#xD;&#xA;")),
               ("&#xa;", c("&#xa;") - c("&#xd;&#xa;")), ("\r\n", c("\r\n")), ("\n", c("\n") - c("\r\n"))]
    nl, cnt = max(options, key=lambda o: o[1])
    return {"nl": nl if cnt > 0 else "&#10;",
            "gt": c("&gt;") >= c(">"),
            "apos": c("&apos;") > 0,
            "tab": "&#x9;" if (c("&#x9;") and not c("&#9;")) else "&#9;"}


def encode_script(code, quote, st):
    v = code.replace("&", "&amp;").replace("<", "&lt;")
    if st["gt"]:
        v = v.replace(">", "&gt;")
    v = v.replace(quote, "&quot;" if quote == '"' else "&apos;")
    if st["apos"] and quote == '"':
        v = v.replace("'", "&apos;")
    return v.replace("\t", st["tab"]).replace("\n", st["nl"])


def export_fixed_sif_file(src_path, xml_root, scripts, fixed, dest):
    """Write a copy of src_path in which only the SCRIPT values of `fixed` ({script id: code}) are replaced.
    The result is re-parsed and compared with the original tree; nothing is written if anything else differs."""
    with open(src_path, "rb") as fh:
        raw = fh.read()
    text, enc, bom = _decode(raw)
    tags = scan_tags(text)
    elems = list(xml_root.iter())
    if len(tags) != len(elems):
        raise ExportError("The file on disk no longer matches the loaded data (%d vs %d elements). Re-open it and try again." % (len(tags), len(elems)))
    st = detect_style(text, tags)
    edits, skipped, patched = [], [], {}
    for sid, code in fixed.items():
        sc = scripts[sid]
        tag = tags[sc["eidx"]]
        if sc["src"] != "attr" or "SCRIPT" not in tag["attrs"] or tag["name"] != sc["el"].tag:
            skipped.append("%s > %s (script is not stored in a SCRIPT attribute)" % (sc["owner"], sc["name"])); continue
        vs, ve, q = tag["attrs"]["SCRIPT"]
        edits.append((vs, ve, encode_script(code, q, st)))
        patched[sc["eidx"]] = code
    if not edits:
        raise ExportError("None of the selected scripts could be patched.")
    out = text
    for vs, ve, val in sorted(edits, reverse=True):
        out = out[:vs] + val + out[ve:]
    data = out.encode(enc, errors="xmlcharrefreplace")
    if bom:
        data = codecs.BOM_UTF8 + data
    # ---- verify: re-parse and compare with the original tree ----
    try:
        new_root = parse_bytes(data)
    except ET.ParseError as ex:
        raise ExportError("The patched file is not well-formed XML (%s). Nothing was written." % ex)
    new_elems = list(new_root.iter())
    if len(new_elems) != len(elems):
        raise ExportError("Element count changed. Nothing was written.")
    for i, (a, b) in enumerate(zip(elems, new_elems)):
        if a.tag != b.tag or (a.text or "") != (b.text or "") or (a.tail or "") != (b.tail or ""):
            raise ExportError("Structure changed near element %d (%s). Nothing was written." % (i, a.tag))
        if i in patched:
            aa, bb = dict(a.attrib), dict(b.attrib)
            aa.pop("SCRIPT", None)
            got = bb.pop("SCRIPT", None)
            if got is None or got.replace("\r\n", "\n").replace("\r", "\n") != patched[i] or aa != bb:
                raise ExportError("Script value verification failed for %s. Nothing was written." % a.get("NAME", a.tag))
        elif a.attrib != b.attrib:
            raise ExportError("Attributes changed near element %d (%s). Nothing was written." % (i, a.tag))
    with open(dest, "wb") as fh:
        fh.write(data)
    return {"patched": len(edits), "skipped": skipped, "style": st, "encoding": enc}
