"""Read SIF (XML) files."""
import re
import xml.etree.ElementTree as ET


def _keep_attr_whitespace(raw):
    """XML parsers normalise raw newlines/tabs in attribute values to spaces, which would turn
    everything after a // comment into one giant comment. Encode them as character references."""
    def fix(m):
        v = m.group(2)
        if b"\n" not in v and b"\r" not in v and b"\t" not in v:
            return m.group(0)
        v = v.replace(b"\r\n", b"&#10;").replace(b"\n", b"&#10;").replace(b"\r", b"&#10;").replace(b"\t", b"&#9;")
        return m.group(1) + v + m.group(3)
    raw = re.sub(rb'(=\s*")([^"]*)(")', fix, raw)
    return re.sub(rb"(=\s*')([^']*)(')", fix, raw)


def parse_bytes(raw):
    raw = _keep_attr_whitespace(raw)
    try:
        return ET.fromstring(raw)
    except ET.ParseError:
        txt = raw.decode("utf-8", errors="replace")
        txt = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]", "", txt)
        txt = re.sub(r"^\s*<\?xml[^>]*\?>", "", txt)
        return ET.fromstring(txt)


def load_xml(path):
    with open(path, "rb") as f:
        return parse_bytes(f.read())


def script_of(el):
    s = el.get("SCRIPT")
    if s and s.strip():
        return s
    if "SCRIPT" in el.tag.upper() and el.text and el.text.strip():
        return el.text
    return None
