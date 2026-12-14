"""Logsource mappings: where a converted rule hangs in the Wazuh rule tree and which
decoded field each Sigma field reads.

Mapping file layout (YAML):

    logsources:
      - logsource: {product: linux, service: sshd}
        parents:                 # one Wazuh rule per parent (OR)
          - {if_group: sshd}
        require:                 # extra conditions added to every rule (optional)
          program_name: '(?i)^cron$'
        keywords: true           # keyword lists allowed (matched with <regex> on the log)
        fields:
          COMMAND: {field: command}         # dynamic decoded field  -> <field name=...>
          USER:    {tag: user}              # static field with its own tag -> <user>
          type:    {log_key: type}          # key=value pair inside the raw log
          Image:   {first_token: command}   # first word of a decoded command line
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .condition import Alt, Atom, Unsupported
from .regex import sigma_value_to_regex

LOG = ("log", None)  # target for <regex>


@dataclass
class Logsource:
    match: dict
    parents: list[dict]
    fields: dict
    require: dict = field(default_factory=dict)
    keywords: bool = True
    testable: bool = True
    source: str = ""

    def matches(self, ls: dict) -> bool:
        ls = {k: str(v).lower() for k, v in (ls or {}).items() if k in ("product", "service", "category")}
        want = {k: str(v).lower() for k, v in self.match.items()}
        return want.items() <= ls.items() and set(ls) <= set(want)

    def target(self, atom: Atom) -> tuple[tuple, Atom]:
        """Return ((kind, name), atom rewritten for that target)."""
        if atom.field is None:
            if not self.keywords:
                raise Unsupported("keyword search not allowed for this logsource")
            return LOG, atom
        spec = self.fields.get(atom.field)
        if spec is None:
            lower = {k.lower(): v for k, v in self.fields.items()}
            spec = lower.get(atom.field.lower())
        if spec is None:
            raise Unsupported(f"field '{atom.field}' has no Wazuh mapping for this logsource")
        if "field" in spec:
            return ("field", spec["field"]), atom
        if "tag" in spec:
            return ("tag", spec["tag"]), atom
        if "log_key" in spec:
            key = re.escape(spec["log_key"])
            alts = []
            for a in atom.alts:
                if a.op != "eq":
                    raise Unsupported(f"only exact match is supported on '{atom.field}' ({a.op} used)")
                alts.append(Alt("re", rf'\b{key}="?{sigma_value_to_regex(a.value)}"?(?=\s|$)'))
            return LOG, Atom(None, tuple(alts), atom.negated)
        if "first_token" in spec:
            alts = []
            for a in atom.alts:
                if a.op not in ("eq", "endswith"):
                    raise Unsupported(f"'{atom.field}|{a.op}' cannot be matched on a command's first word")
                base = a.value.rsplit("/", 1)[-1]
                alts.append(Alt("re", rf"^\s*(?:\S*/)?{sigma_value_to_regex(base)}(?=\s|$)"))
            return ("field", spec["first_token"]), Atom(atom.field, tuple(alts), atom.negated)
        raise Unsupported(f"bad mapping for field '{atom.field}': {spec}")


def load_mappings(paths: list[Path]) -> list[Logsource]:
    out = []
    for p in paths:
        data = yaml.safe_load(Path(p).read_text(encoding="utf-8")) or {}
        for entry in data.get("logsources", []):
            out.append(Logsource(
                match=entry["logsource"],
                parents=entry.get("parents") or [{}],
                fields=entry.get("fields") or {},
                require=entry.get("require") or {},
                keywords=entry.get("keywords", True),
                testable=entry.get("testable", data.get("testable", True)),
                source=Path(p).name,
            ))
    return out


def default_mapping_paths() -> list[Path]:
    root = Path(__file__).resolve().parent.parent / "mappings"
    return sorted(root.glob("*.yml"))


def find_logsource(mappings: list[Logsource], ls: dict) -> Logsource:
    for m in mappings:
        if m.matches(ls):
            return m
    desc = ", ".join(f"{k}={v}" for k, v in (ls or {}).items() if k in ("product", "service", "category"))
    raise Unsupported(f"no mapping for logsource ({desc})")
