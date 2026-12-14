"""Sigma values -> PCRE2 fragments for Wazuh rules.

Each alternative becomes two forms:
  simple : used when a field has one positive condition, e.g. ``curl$``
  look   : used inside a lookahead anchored at the start of the value, e.g. ``.*curl$``
Several conditions on the same field become one regex:
  ^(?=look1)(?=look2)(?!look3)
"""
from __future__ import annotations

import re

from .condition import Alt, Atom, Unsupported


_META = set("\\.^$|?*+()[]{}")


def _esc(c: str) -> str:
    return "\\" + c if c in _META else c


def sigma_value_to_regex(value: str) -> str:
    """Translate Sigma wildcards (* and ?) with Sigma escaping (\\*, \\?, \\\\) to PCRE2."""
    out = []
    i = 0
    while i < len(value):
        c = value[i]
        if c == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            out.append(_esc(value[i + 1]))
            i += 2
            continue
        if c == "*":
            out.append(".*")
        elif c == "?":
            out.append(".")
        else:
            out.append(_esc(c))
        i += 1
    return "".join(out)


def _wrap_case(frag: str, cased: bool) -> str:
    return f"(?-i:{frag})" if cased else frag


def alt_forms(alt: Alt) -> tuple[str, str]:
    """Return (simple, look) regex forms of one alternative."""
    if alt.op == "re":
        try:
            re.compile(alt.value)
        except re.error as e:
            raise Unsupported(f"regex does not compile: {e}") from e
        body = _wrap_case(f"(?:{alt.value})", alt.cased)
        anchored = alt.value.startswith("^")
        return body, (body if anchored else ".*?" + body)
    frag = _wrap_case(sigma_value_to_regex(alt.value), alt.cased)
    if alt.op == "eq":
        return f"^{frag}$", f"{frag}$"
    if alt.op == "startswith":
        return f"^{frag}", frag
    if alt.op == "endswith":
        return f"{frag}$", f".*{frag}$"
    if alt.op == "contains":
        return frag, f".*{frag}"
    raise Unsupported(f"operator '{alt.op}'")


def _union(parts: list[str]) -> str:
    parts = list(dict.fromkeys(parts))
    return parts[0] if len(parts) == 1 else "(?:" + "|".join(parts) + ")"


def atoms_to_regex(atoms: list[Atom], forms=alt_forms) -> str:
    """Merge every condition on one target into a single PCRE2 expression."""
    pos = [a for a in atoms if not a.negated]
    neg = [a for a in atoms if a.negated]
    prefix = "(?is)"
    if len(pos) == 1 and not neg:
        simples = [forms(x)[0] for x in pos[0].alts]
        return prefix + (simples[0] if len(simples) == 1 else "(?:" + "|".join(simples) + ")")
    body = "^"
    for a in pos:
        body += "(?=" + _union([forms(x)[1] for x in a.alts]) + ")"
    for a in neg:
        body += "(?!" + _union([forms(x)[1] for x in a.alts]) + ")"
    return prefix + body
