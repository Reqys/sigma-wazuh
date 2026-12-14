"""Replay sample logs through wazuh-logtest and check that each converted rule fires.

Sample file (tests/samples/*.yml):

    sigma_id: 6f1c...            # the Sigma rule's id
    match:                       # every line must raise one of the rule's Wazuh ids
      - "Dec 14 10:00:01 host sshd[1]: ..."
    no_match:                    # no line may raise one of the rule's Wazuh ids
      - "..."

wazuh-logtest builds a fresh ruleset for every session, so the generated file is
picked up without restarting the manager.
"""
from __future__ import annotations

import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

import yaml

RULES_PATH = "/var/ossec/etc/rules/sigma_rules.xml"
LOGTEST = "/var/ossec/bin/wazuh-logtest"


@dataclass
class Sample:
    path: Path
    sigma_id: str
    match: list[str]
    no_match: list[str]


@dataclass
class LineResult:
    line: str
    expect: bool
    fired: str | None      # rule id that produced the alert (or last rule matched)
    level: str | None
    ok: bool


def load_samples(folder: Path) -> dict[str, Sample]:
    out = {}
    for f in sorted(Path(folder).glob("*.yml")):
        d = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
        if "sigma_id" not in d:
            continue
        out[str(d["sigma_id"])] = Sample(f, str(d["sigma_id"]), d.get("match") or [], d.get("no_match") or [])
    return out


class Docker:
    def __init__(self, container: str):
        self.container = container

    def run(self, *args, check=True, input=None) -> str:
        p = subprocess.run(["docker", *args], capture_output=True, text=True, encoding="utf-8",
                           errors="replace", input=input)
        if check and p.returncode != 0:
            raise RuntimeError(f"docker {' '.join(args)} failed: {p.stderr.strip() or p.stdout.strip()}")
        return p.stdout

    def exec(self, cmd: str, check=True) -> str:
        return self.run("exec", self.container, "bash", "-c", cmd, check=check)

    def put(self, text: str, dest: str):
        fd, tmp = tempfile.mkstemp(suffix=".txt")
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
            self.run("cp", tmp, f"{self.container}:{dest}")
        finally:
            os.unlink(tmp)

    def install_rules(self, xml: str):
        self.put(xml, RULES_PATH)
        self.exec(f"chown wazuh:wazuh {RULES_PATH} && chmod 660 {RULES_PATH}")

    def remove_rules(self):
        self.exec(f"rm -f {RULES_PATH}")

    def logtest(self, lines: list[str]) -> list[tuple[str | None, str | None]]:
        self.put("\n".join(lines) + "\n", "/tmp/sigma2wazuh_lines.txt")
        out = self.exec(f"{LOGTEST} < /tmp/sigma2wazuh_lines.txt 2>&1", check=False)
        if "Wazuh-logtest error" in out:
            err = "\n".join(l.strip() for l in out.splitlines() if "ERROR" in l)
            raise RuntimeError(f"wazuh-logtest rejected the ruleset:\n{err}")
        return parse_logtest(out, len(lines))


def parse_logtest(out: str, n: int) -> list[tuple[str | None, str | None]]:
    blocks = out.split("**Phase 1: Completed pre-decoding.")[1:]
    res = []
    for b in blocks:
        if "**Phase 3" not in b:
            res.append((None, None))
            continue
        p3 = b.split("**Phase 3", 1)[1]
        rid = re.search(r"\bid: '(\d+)'", p3)
        lvl = re.search(r"\blevel: '(\d+)'", p3)
        res.append((rid.group(1) if rid else None, lvl.group(1) if lvl else None))
    if len(res) != n:
        raise RuntimeError(f"expected {n} logtest results, got {len(res)}")
    return res


def run_sample(docker: Docker, sample: Sample, ids: list[int]) -> list[LineResult]:
    lines = [(l, True) for l in sample.match] + [(l, False) for l in sample.no_match]
    out = []
    # One logtest session per line: stateful rules (first-time, frequency) cannot leak between lines.
    for line, expect in lines:
        (fired, level), = docker.logtest([line])
        hit = fired is not None and int(fired) in ids
        out.append(LineResult(line, expect, fired, level, hit == expect))
    return out
