"""Low-level eScript scanning: strip comments/strings, find functions."""
import re
from functools import lru_cache


@lru_cache(maxsize=64)
def scan(code):
    """Return (no_comments, masked). Both keep original length and newlines.
    masked additionally blanks string contents so braces in strings are safe."""
    nc, mk = [], []
    i, n, state = 0, len(code), None
    while i < n:
        c = code[i]
        d = code[i + 1] if i + 1 < n else ""
        if state is None:
            if c == "/" and d == "/":
                state = "line"; nc += "  "; mk += "  "; i += 2; continue
            if c == "/" and d == "*":
                state = "block"; nc += "  "; mk += "  "; i += 2; continue
            if c in "\"'":
                state = c
            nc.append(c); mk.append(c); i += 1
        elif state == "line":
            if c == "\n":
                state = None; nc.append(c); mk.append(c)
            else:
                nc.append(" "); mk.append(" ")
            i += 1
        elif state == "block":
            if c == "*" and d == "/":
                state = None; nc += "  "; mk += "  "; i += 2; continue
            k = "\n" if c == "\n" else " "
            nc.append(k); mk.append(k); i += 1
        else:  # inside a string
            if c == "\\" and i + 1 < n:
                nc += [c, d]; mk += [" ", "\n" if d == "\n" else " "]; i += 2; continue
            if c == state:
                state = None; nc.append(c); mk.append(c)
            elif c == "\n":
                state = None; nc.append(c); mk.append(c)
            else:
                nc.append(c); mk.append(" ")
            i += 1
    return "".join(nc), "".join(mk)


def match(text, i, open_c, close_c):
    depth = 0
    for j in range(i, len(text)):
        if text[j] == open_c:
            depth += 1
        elif text[j] == close_c:
            depth -= 1
            if depth == 0:
                return j
    return len(text) - 1


@lru_cache(maxsize=64)
def _find_functions(masked):
    out, last_end = [], -1
    for m in re.finditer(r"\bfunction\s+(\w+)\s*\(", masked):
        if m.start() < last_end:
            continue
        b = masked.find("{", m.end())
        if b < 0:
            continue
        e = match(masked, b, "{", "}")
        out.append((m.group(1), m.start(), b, e))
        last_end = e
    return tuple(out)


def find_functions(masked):
    return list(_find_functions(masked))
