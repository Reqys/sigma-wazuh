"""Sigma detection -> boolean expression -> disjunctive normal form.

Expression nodes:
    Atom                      one field (or the raw log for keywords) with OR-ed alternatives
    ("and", [nodes])
    ("or", [nodes])
    ("not", node)
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field, replace
from itertools import product


class Unsupported(Exception):
    """The rule uses a Sigma feature this converter does not translate."""


@dataclass(frozen=True)
class Alt:
    op: str            # eq | contains | startswith | endswith | re
    value: str
    cased: bool = False


@dataclass(frozen=True)
class Atom:
    field: str | None  # None = keyword search on the raw log
    alts: tuple[Alt, ...]
    negated: bool = False

    def negate(self) -> "Atom":
        return replace(self, negated=not self.negated)


# ---------------------------------------------------------------- detection

SUPPORTED_MODS = {"contains", "startswith", "endswith", "all", "re", "cased", "windash"}
KNOWN_UNSUPPORTED = {"base64", "base64offset", "cidr", "utf16", "utf16le", "utf16be", "wide",
                     "expand", "exists", "lt", "lte", "gt", "gte", "fieldref", "i", "m", "s"}


def _scalar(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    if isinstance(v, str):
        return v
    raise Unsupported(f"value type {type(v).__name__} ({v!r})")


def _windash(value: str) -> list[str]:
    if "-" not in value:
        return [value]
    return [value, value.replace("-", "/")]


def field_expr(key: str, values):
    name, *mods = key.split("|")
    for m in mods:
        if m in KNOWN_UNSUPPORTED or m not in SUPPORTED_MODS:
            raise Unsupported(f"modifier '{m}' on field '{name}'")
    op = "eq" if name else "contains"   # '|all' with no field name = keyword list
    for m in ("contains", "startswith", "endswith", "re"):
        if m in mods:
            op = m
    cased = "cased" in mods
    if values is None:
        raise Unsupported(f"null value (field '{name}' must be absent)")
    vals = values if isinstance(values, list) else [values]
    if not vals:
        raise Unsupported(f"empty value list on field '{name}'")
    if any(v is None for v in vals):
        raise Unsupported(f"null value in list on field '{name}'")
    strs = [_scalar(v) for v in vals]
    if "windash" in mods:
        strs = [w for s in strs for w in _windash(s)]
    alts = [Alt(op, s, cased) for s in strs]
    fname = name or None
    if "all" in mods:
        return ("and", [Atom(fname, (a,)) for a in alts])
    return Atom(fname, tuple(alts))


def selection_expr(name: str, body):
    if isinstance(body, dict):
        if not body:
            raise Unsupported(f"empty selection '{name}'")
        return ("and", [field_expr(k, v) for k, v in body.items()])
    if isinstance(body, list):
        if all(not isinstance(x, (dict, list)) for x in body):
            return Atom(None, tuple(Alt("contains", _scalar(x)) for x in body))
        parts = []
        for x in body:
            if isinstance(x, dict):
                parts.append(selection_expr(name, x))
            elif isinstance(x, list):
                raise Unsupported(f"nested list in selection '{name}'")
            else:
                parts.append(Atom(None, (Alt("contains", _scalar(x)),)))
        return ("or", parts)
    return Atom(None, (Alt("contains", _scalar(body)),))


# ---------------------------------------------------------------- condition

_TOKEN = re.compile(r"\(|\)|[^\s()]+")


def parse_condition(cond: str, detection: dict):
    if isinstance(cond, list):
        if len(cond) != 1:
            raise Unsupported("multiple conditions")
        cond = cond[0]
    if "|" in cond:
        raise Unsupported("aggregation in condition (count/near/...)")
    tokens = _TOKEN.findall(cond)
    names = [k for k in detection if k not in ("condition", "timeframe")]
    pos = 0

    def peek():
        return tokens[pos].lower() if pos < len(tokens) else None

    def take():
        nonlocal pos
        t = tokens[pos]
        pos += 1
        return t

    def selection(n):
        if n not in detection:
            raise Unsupported(f"condition refers to unknown selection '{n}'")
        return selection_expr(n, detection[n])

    def matching(pattern):
        if pattern == "them":
            hits = [n for n in names if not n.startswith("_")]
        else:
            hits = [n for n in names if fnmatch.fnmatchcase(n, pattern)]
        if not hits:
            raise Unsupported(f"'{pattern}' matches no selection")
        return hits

    def expr():
        parts = [term()]
        while peek() == "or":
            take()
            parts.append(term())
        return parts[0] if len(parts) == 1 else ("or", parts)

    def term():
        parts = [factor()]
        while peek() == "and":
            take()
            parts.append(factor())
        return parts[0] if len(parts) == 1 else ("and", parts)

    def factor():
        t = peek()
        if t is None:
            raise Unsupported("unexpected end of condition")
        if t == "not":
            take()
            return ("not", factor())
        if t == "(":
            take()
            e = expr()
            if peek() != ")":
                raise Unsupported("unbalanced parentheses in condition")
            take()
            return e
        if t in ("1", "any", "all") and pos + 1 < len(tokens) and tokens[pos + 1].lower() == "of":
            take(); take()
            if peek() is None:
                raise Unsupported("'of' without a target")
            sels = [selection(n) for n in matching(take())]
            if len(sels) == 1:
                return sels[0]
            return ("and" if t == "all" else "or", sels)
        if t in ("and", "or", ")"):
            raise Unsupported(f"unexpected '{t}' in condition")
        return selection(take())

    result = expr()
    if pos != len(tokens):
        raise Unsupported(f"trailing tokens in condition: {' '.join(tokens[pos:])}")
    return result


# ---------------------------------------------------------------- normal forms

def nnf(node, neg=False):
    if isinstance(node, Atom):
        return node.negate() if neg else node
    kind = node[0]
    if kind == "not":
        return nnf(node[1], not neg)
    kids = [nnf(k, neg) for k in node[1]]
    if neg:
        kind = "or" if kind == "and" else "and"
    return simplify((kind, kids))


def simplify(node):
    """Flatten nested and/or, and merge atoms on the same field where that keeps meaning:
    OR of positive atoms on one field -> one atom; AND of negated atoms -> one negated atom."""
    if isinstance(node, Atom):
        return node
    kind, kids = node
    flat = []
    for k in kids:
        k = simplify(k)
        if not isinstance(k, Atom) and k[0] == kind:
            flat.extend(k[1])
        else:
            flat.append(k)
    mergeable_neg = kind == "and"
    merged: dict[tuple, Atom] = {}
    out = []
    for k in flat:
        if isinstance(k, Atom) and k.negated == mergeable_neg:
            key = (k.field, k.negated)
            if key in merged:
                old = merged[key]
                alts = old.alts + tuple(a for a in k.alts if a not in old.alts)
                merged[key] = replace(old, alts=alts)
                out[out.index(old)] = merged[key]
                continue
            merged[key] = k
        out.append(k)
    return out[0] if len(out) == 1 else (kind, out)


def dnf(node, cap: int = 16) -> list[list[Atom]]:
    if isinstance(node, Atom):
        return [[node]]
    kind, kids = node
    if kind == "or":
        res = [c for k in kids for c in dnf(k, cap)]
    elif kind == "and":
        res = [[]]
        for k in kids:
            res = [a + b for a, b in product(res, dnf(k, cap))]
            if len(res) > cap:
                break
    else:
        raise ValueError("dnf() needs NNF input")
    if len(res) > cap:
        raise Unsupported(f"condition expands to more than {cap} Wazuh rules")
    uniq = []
    for conj in res:
        c = list(dict.fromkeys(conj))
        if c not in uniq:
            uniq.append(c)
    return uniq


def to_dnf(detection: dict, cap: int = 16) -> list[list[Atom]]:
    if "timeframe" in detection:
        raise Unsupported("timeframe (correlation) is not converted")
    if "condition" not in detection:
        raise Unsupported("detection has no condition")
    tree = parse_condition(detection["condition"], detection)
    return dnf(nnf(tree), cap)
