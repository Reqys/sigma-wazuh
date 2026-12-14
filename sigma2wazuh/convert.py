"""Sigma rule files -> Wazuh rules XML."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from xml.sax.saxutils import escape

import yaml

from .condition import Atom, Unsupported, to_dnf
from .mapping import LOG, Logsource, find_logsource
from .regex import atoms_to_regex

LEVELS = {"informational": 3, "low": 5, "medium": 8, "high": 12, "critical": 14}
MITRE_TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.I)


@dataclass
class SigmaRule:
    path: Path
    data: dict

    @property
    def id(self) -> str:
        return str(self.data.get("id", self.path.stem))

    @property
    def title(self) -> str:
        return str(self.data.get("title", self.path.stem))


@dataclass
class Result:
    rule: SigmaRule
    wazuh_ids: list[int] = field(default_factory=list)
    xml: str = ""
    reason: str = ""
    testable: bool = True
    warnings: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return bool(self.wazuh_ids)


def load_sigma(paths: list[Path]) -> list[SigmaRule]:
    files: list[Path] = []
    for p in map(Path, paths):
        if p.is_dir():
            files += sorted(list(p.rglob("*.yml")) + list(p.rglob("*.yaml")))
        else:
            files.append(p)
    rules = []
    for f in files:
        for doc in yaml.safe_load_all(f.read_text(encoding="utf-8")):
            if isinstance(doc, dict) and "detection" in doc:
                rules.append(SigmaRule(f, doc))
    return rules


def _mitre(tags) -> list[str]:
    ids = []
    for t in tags or []:
        m = MITRE_TAG.match(str(t))
        if m:
            ids.append(m.group(1).upper())
    return list(dict.fromkeys(ids))


def _xml_elem(kind: str, name: str | None, regex: str, negate: bool = False) -> str:
    r = escape(regex)
    neg = ' negate="yes"' if negate else ""
    if kind == "field":
        return f'<field name="{escape(name)}" type="pcre2"{neg}>{r}</field>'
    if kind == "tag":
        return f'<{name} type="pcre2"{neg}>{r}</{name}>'
    return f'<regex type="pcre2"{neg}>{r}</regex>'


def _target_elem(kind: str, name: str | None, atoms: list) -> str:
    """One element per target. When every condition on it is negated, emit the positive
    form with negate="yes" so the rule also matches events where the field is absent
    (Sigma: a missing field is not equal to the value)."""
    if all(a.negated for a in atoms):
        alts = tuple(dict.fromkeys(x for a in atoms for x in a.alts))
        return _xml_elem(kind, name, atoms_to_regex([Atom(atoms[0].field, alts)]), negate=True)
    return _xml_elem(kind, name, atoms_to_regex(atoms))


def _parent_elems(parent: dict) -> list[str]:
    out = []
    for k, v in parent.items():
        out.append(f"<{k}>{escape(str(v))}</{k}>")
    return out


def convert_rule(rule: SigmaRule, mappings: list[Logsource], next_id: int, cap: int = 16) -> Result:
    res = Result(rule)
    try:
        d = rule.data
        if d.get("status") == "deprecated":
            raise Unsupported("rule is deprecated")
        if "correlation" in d:
            raise Unsupported("correlation rules are not converted")
        ls = find_logsource(mappings, d.get("logsource"))
        res.testable = ls.testable
        conjunctions = to_dnf(d["detection"], cap)
        bodies = []
        for conj in conjunctions:
            groups: dict[tuple, list] = {}
            for atom in conj:
                tgt, mapped = ls.target(atom)
                groups.setdefault(tgt, []).append(mapped)
            elems = [_target_elem(k, n, a) for (k, n), a in groups.items()]
            for (k, n), a in groups.items():
                w = f"negated condition on \u0027{n}\u0027 only matches events where that field exists"
                if k != "log" and any(x.negated for x in a) and w not in res.warnings:
                    res.warnings.append(w)
            for tag, rx in ls.require.items():
                elems.append(_xml_elem("tag", tag, rx))
            bodies.append(elems)
        if len(bodies) * len(ls.parents) > cap:
            raise Unsupported(f"needs {len(bodies) * len(ls.parents)} Wazuh rules (cap {cap})")
    except Unsupported as e:
        res.reason = str(e)
        return res
    except (KeyError, TypeError, AttributeError) as e:
        res.reason = f"malformed rule: {e!r}"
        return res

    level = LEVELS.get(str(d.get("level", "medium")).lower(), 8)
    mitre = _mitre(d.get("tags"))
    title = escape(rule.title)
    chunks = [f"  <!-- Sigma {escape(rule.id)} | {escape(rule.path.name)} | logsource mapping: {ls.source} -->"]
    rid = next_id
    for parent in ls.parents:
        for elems in bodies:
            lines = [f'  <rule id="{rid}" level="{level}">']
            lines += ["    " + e for e in _parent_elems(parent) + elems]
            lines.append(f"    <description>Sigma: {title}</description>")
            if mitre:
                lines.append("    <mitre>")
                lines += [f"      <id>{m}</id>" for m in mitre]
                lines.append("    </mitre>")
            lines.append("  </rule>")
            chunks.append("\n".join(lines))
            res.wazuh_ids.append(rid)
            rid += 1
    res.xml = "\n".join(chunks)
    return res


def convert_all(rules: list[SigmaRule], mappings: list[Logsource], start_id: int = 100500,
                cap: int = 16) -> tuple[list[Result], str]:
    results, nid = [], start_id
    for r in rules:
        res = convert_rule(r, mappings, nid, cap)
        results.append(res)
        if res.ok:
            nid = res.wazuh_ids[-1] + 1
    body = "\n\n".join(r.xml for r in results if r.ok)
    xml = ("<!-- Generated by sigma2wazuh. Do not edit by hand; regenerate from the Sigma rules. -->\n"
           f'<group name="sigma,">\n\n{body}\n\n</group>\n')
    return results, xml
