import re
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from sigma2wazuh.condition import Alt, Atom, Unsupported, parse_condition, to_dnf
from sigma2wazuh.convert import SigmaRule, convert_all, convert_rule, load_sigma
from sigma2wazuh.harness import load_samples, parse_logtest
from sigma2wazuh.mapping import default_mapping_paths, load_mappings
from sigma2wazuh.regex import atoms_to_regex, sigma_value_to_regex

ROOT = Path(__file__).resolve().parent.parent
MAPS = load_mappings(default_mapping_paths())


def pcre(rx: str) -> re.Pattern:
    """PCRE2 and Python re agree on everything the converter emits."""
    return re.compile(rx)


# ------------------------------------------------------------------ condition

def test_condition_precedence_and_parens():
    det = {"a": {"x": 1}, "b": {"y": 2}, "c": {"z": 3}}
    tree = parse_condition("a or b and not c", det)
    assert tree[0] == "or" and tree[1][1][0] == "and"
    tree = parse_condition("(a or b) and not c", det)
    assert tree[0] == "and"


def test_one_of_and_all_of_them():
    det = {"sel_a": {"x": 1}, "sel_b": {"y": 2}, "_hidden": {"z": 3}, "condition": ""}
    assert len(to_dnf({**det, "condition": "1 of sel_*"})) == 2
    conj = to_dnf({**det, "condition": "all of them"})
    assert len(conj) == 1 and {a.field for a in conj[0]} == {"x", "y"}


def test_not_pushes_down_with_de_morgan():
    det = {"sel": {"a": "1"}, "filter": {"b": "2", "c": "3"}, "condition": "sel and not filter"}
    conj = to_dnf(det)
    # not (b and c) -> (not b) or (not c) -> two rules
    assert len(conj) == 2
    assert all(any(x.negated for x in c) for c in conj)


def test_values_on_one_field_stay_one_rule():
    det = {"sel": {"Image|endswith": ["/a", "/b", "/c"]}, "condition": "sel"}
    conj = to_dnf(det)
    assert len(conj) == 1 and len(conj[0][0].alts) == 3


def test_list_of_maps_is_or():
    det = {"sel": [{"a1": "x"}, {"a2": "x"}], "condition": "sel"}
    assert len(to_dnf(det)) == 2


def test_dnf_cap():
    det = {f"s{i}": [{"a": "1"}, {"b": "1"}] for i in range(6)}
    det["condition"] = "all of s*"
    with pytest.raises(Unsupported, match="more than 16"):
        to_dnf(det)


@pytest.mark.parametrize("det,msg", [
    ({"k": ["x"], "condition": "k | count() > 5"}, "aggregation"),
    ({"k": ["x"], "timeframe": "5m", "condition": "k"}, "timeframe"),
    ({"s": {"a|base64": "x"}, "condition": "s"}, "base64"),
    ({"s": {"a|cidr": "10.0.0.0/8"}, "condition": "s"}, "cidr"),
    ({"s": {"a": None}, "condition": "s"}, "null"),
    ({"s": {"a": "x"}, "condition": "t"}, "unknown selection"),
])
def test_unsupported_features(det, msg):
    with pytest.raises(Unsupported, match=msg):
        to_dnf(det)


# ------------------------------------------------------------------ regex

def test_wildcards_and_escapes():
    assert sigma_value_to_regex("a*b?c") == "a.*b.c"
    assert sigma_value_to_regex(r"a\*b") == r"a\*b"
    assert sigma_value_to_regex("C:\\Windows\\x.exe") == r"C:\\Windows\\x\.exe"


@pytest.mark.parametrize("op,value,hit,miss", [
    ("eq", "bash", "BASH", "bash2"),
    ("contains", "tmp", "/var/tmp/x", "/var/log"),
    ("startswith", "/tmp/", "/tmp/a", "/x/tmp/a"),
    ("endswith", "/curl", "/usr/bin/curl", "/usr/bin/curl2"),
])
def test_single_operator(op, value, hit, miss):
    rx = pcre(atoms_to_regex([Atom("f", (Alt(op, value),))]))
    assert rx.search(hit) and not rx.search(miss)


def test_merged_lookaheads():
    atoms = [Atom("f", (Alt("contains", "base64"),)), Atom("f", (Alt("contains", " -d"),)),
             Atom("f", (Alt("contains", ".pem"),), negated=True)]
    rx = pcre(atoms_to_regex(atoms))
    assert rx.search("echo x | base64 -d | sh")
    assert not rx.search("base64 -d cert.pem")
    assert not rx.search("base64 file")


def test_cased_modifier():
    rx = pcre(atoms_to_regex([Atom("f", (Alt("eq", "Root", cased=True),))]))
    assert rx.search("Root") and not rx.search("root")


# ------------------------------------------------------------------ conversion

def _rule(doc: dict) -> SigmaRule:
    return SigmaRule(Path("t.yml"), doc)


def test_unknown_logsource_is_skipped():
    r = convert_rule(_rule({"title": "x", "logsource": {"product": "macos"},
                            "detection": {"s": ["x"], "condition": "s"}}), MAPS, 100)
    assert not r.ok and "no mapping" in r.reason


def test_unmapped_field_is_skipped():
    r = convert_rule(_rule({"title": "x", "logsource": {"product": "linux", "service": "sudo"},
                            "detection": {"s": {"Nope": "x"}, "condition": "s"}}), MAPS, 100)
    assert not r.ok and "Nope" in r.reason


def test_negation_only_field_uses_negate_attribute():
    r = convert_rule(_rule({"title": "x", "logsource": {"product": "linux", "service": "sudo"},
                            "detection": {"s": {"COMMAND|contains": "a"}, "f": {"PWD": "/root"},
                                          "condition": "s and not f"}}), MAPS, 100)
    assert 'name="pwd" type="pcre2" negate="yes"' in r.xml and r.warnings


def test_repo_rules_convert_to_valid_xml_with_unique_ids():
    results, xml = convert_all(load_sigma([ROOT / "rules"]), MAPS)
    root = ET.fromstring(xml)
    ids = [int(r.get("id")) for r in root.iter("rule")]
    assert len(ids) == len(set(ids)) == sum(len(r.wazuh_ids) for r in results)
    for el in root.iter():
        if el.get("type") == "pcre2":
            pcre(el.text)
    skipped = [r for r in results if not r.ok]
    assert [r.rule.path.name for r in skipped] == ["lnx_sshd_bruteforce_count.yml"]


def test_every_testable_rule_has_samples():
    results, _ = convert_all(load_sigma([ROOT / "rules"]), MAPS)
    samples = load_samples(ROOT / "tests" / "samples")
    for r in results:
        if r.ok and r.testable:
            s = samples[r.rule.id]
            assert s.match and s.no_match, r.rule.title


# ------------------------------------------------------------------ harness parsing

def test_parse_logtest_output():
    out = """Starting wazuh-logtest v4.14.11
**Phase 1: Completed pre-decoding.
\tfull event: 'a'
**Phase 2: Completed decoding.
\tNo decoder matched.

**Phase 1: Completed pre-decoding.
\tfull event: 'b'
**Phase 3: Completed filtering (rules).
\tid: '100518'
\tlevel: '8'
**Alert to be generated.
"""
    assert parse_logtest(out, 2) == [(None, None), ("100518", "8")]
