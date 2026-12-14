# sigma2wazuh

Convert [Sigma](https://github.com/SigmaHQ/sigma) detection rules into Wazuh rules, then
replay sample logs through `wazuh-logtest` to prove every converted rule fires on the
attack and stays quiet on the look-alike benign event.

It is the rule-engineering half of a small Wazuh detection lab
([wazuh-detection-lab](https://github.com/Reqys/wazuh-detection-lab)): write detections once in
Sigma, generate the Wazuh XML, and keep a test that fails the moment a rule stops matching.

## Results

Run against a Wazuh 4.14.11 manager (`results/logtest-run.txt`):

- **13 of 14** Sigma rules converted into **25** Wazuh rules
- **12 of 12** testable rules proven: **47 of 47** sample lines behave as expected
  (23 attack lines raise the converted rule, 24 benign lines do not)

| Sigma rule | ATT&CK | Logsource | Wazuh rule ids |
|---|---|---|---|
| SSH login attempt for a non-existent user | T1110.001 | sshd | 100518 |
| Successful SSH login as root | T1078.003 | sshd | 100519 |
| Sudo command grants NOPASSWD or writes to sudoers | T1548.003 | sudo | 100521–100522 |
| Interactive root shell through sudo | T1548.003 | sudo | 100520 |
| New local user with UID 0 | T1136.001 | auth | 100508–100509 |
| Cron job downloads a script and pipes it to a shell | T1053.003, T1105 | cron | 100510–100511 |
| Curl or wget writes a download into a temp directory | T1105 | auditd | 100501–100504 |
| Shell utility writes to sshd_config | T1098, T1556 | auditd | 100505–100507 |
| Crontab edited or replaced | T1053.003 | auditd | 100500 |
| Remote script piped into a shell | T1059.004 | process_creation | 100514–100515 |
| Base64 payload decoded and executed | T1140 | process_creation | 100512–100513 |
| Netcat started with a shell attached | T1059.004 | process_creation | 100516–100517 |
| Certutil used to download a file | T1105 | Windows process_creation | 100523–100524 (converted, not replayed) |
| SSH brute force from one source | T1110 | sshd | skipped: uses `count()` over a timeframe |

Generated output: [`examples/sigma_rules.xml`](examples/sigma_rules.xml),
[`examples/conversion-report.md`](examples/conversion-report.md).

## Usage

Python 3.10+ and PyYAML. The test command also needs Docker access to a Wazuh manager container.

```bash
pip install -e .[test]

# Convert rules (files or folders) into one Wazuh rules file
sigma2wazuh convert rules/ -o out/sigma_rules.xml --start-id 100500 --report out/report.md

# Prove them: install into the manager, replay tests/samples/*.yml, remove again
sigma2wazuh test rules/ --container single-node-wazuh.manager-1 -v

# Same checks without Docker (conversion + every rule has samples)
sigma2wazuh test rules/ --dry-run

pytest   # unit tests for the parser, normal forms, regex generation and XML
```

`convert` also writes `<output>.map.json`: Sigma id → Wazuh rule ids, or the reason a rule
was skipped.

`test` copies the rules to `/var/ossec/etc/rules/sigma_rules.xml`, runs every sample line in
its own `wazuh-logtest` session, prints a pass/fail table and exits non-zero on any failure.
`wazuh-logtest` builds the ruleset per session, so the manager is not restarted and its live
ruleset is untouched; the file is deleted afterwards unless `--keep` is given. To deploy the
rules for real, copy the generated file to the manager and restart it.

### Sample files

```yaml
# tests/samples/lnx_sudo_root_shell.yml
sigma_id: d0840710-29c2-479d-a706-855a96e4f1d0
match:      # each line must raise one of this rule's Wazuh ids
  - 'Dec 14 10:02:01 target01 sudo:  analyst : TTY=pts/0 ; PWD=/home/analyst ; USER=root ; COMMAND=/bin/bash'
no_match:   # no line may raise one of them
  - 'Dec 14 10:02:04 target01 sudo:  analyst : TTY=pts/0 ; PWD=/home/analyst ; USER=postgres ; COMMAND=/bin/bash'
```

## How the conversion works

1. **Condition → DNF.** The Sigma condition (`and`, `or`, `not`, parentheses, `1 of x*`,
   `all of them`) is parsed, negations are pushed down to the field conditions, and the
   result is expanded into an OR of ANDs. A Wazuh rule is a pure AND, so each AND term
   becomes one Wazuh rule. Values listed under one field stay in one rule as an
   alternation; only ORs across different fields create extra rules (capped at 16).
2. **One regex per field.** All conditions on the same field merge into one anchored PCRE2
   expression, e.g. `CommandLine|contains|all: [base64, ' -d']` plus a `not` filter on
   `.pem` becomes `(?is)^(?=.*base64)(?=.* -d)(?!.*\.pem)`. Sigma's case-insensitive
   matching, `*`/`?` wildcards and the `contains`, `startswith`, `endswith`, `all`, `re`,
   `cased` and `windash` modifiers are supported. Keyword lists become `<regex>` on the log.
3. **Placement in the rule tree.** A child of the root rule (for example `if_sid 5700` for
   sshd) never fires when a stock child such as 5710 matches first. The mappings use
   `<if_group>` instead (`sshd`, `sudo`, `audit`, `syslog`, ...), so the converted rule is
   evaluated under whichever stock rule matched the event. Logsources whose events may have
   no decoder at all (auth, syslog, cron) also get a top-level copy.
4. **Field mapping.** `mappings/*.yml` maps each logsource to its parent and each Sigma field
   to a decoded Wazuh field, a static-field tag (`<user>`, `<program_name>`), a `key=value`
   pair in the raw line (auditd `type=EXECVE`) or the first word of a logged command line.
   Field names were taken from the manager's decoders and checked with `wazuh-logtest`.

| Mapping file | Logsources |
|---|---|
| `linux.yml` | sshd, sudo, auth, syslog, cron, auditd |
| `linux-bash-audit.yml` | process_creation from the lab's `bash-audit` shell trail |
| `windows.yml` | Sysmon process_creation, Security channel (conversion only) |

## Limits

- Not converted, reported with the reason: aggregations and correlations (`count()`,
  `timeframe`, correlation rules), `base64`/`base64offset`, `cidr`, `utf16`, `exists`,
  numeric comparisons, `null` values, unmapped fields or logsources.
- A negated condition on a field only matches events where that field exists. Wazuh skips a
  field check on an absent field even with `negate="yes"`; the report flags these rules.
- `srcuser` is a static Wazuh field with no rule tag, so Sigma fields that map to it cannot
  be matched. `<user>` matches `dstuser`.
- Windows rules are converted but not replayed: `wazuh-logtest` reads a raw line and cannot
  feed an EventChannel event. The generated XML still loads in `wazuh-logtest` with the rest
  of the file; check the behaviour on a Windows agent.
- `Image` on the bash-audit trail is matched on the first word's basename, because the shell
  logs the command as typed, not the resolved path.

## Layout

```
sigma2wazuh/   condition.py (parser, NNF, DNF)  regex.py  mapping.py  convert.py  harness.py  cli.py
mappings/      logsource → Wazuh parent and field maps
rules/         Sigma rules (Linux sshd, sudo, auth, cron, auditd, process_creation; one Windows)
tests/         samples/*.yml replay data, test_convert.py unit tests
examples/      generated sigma_rules.xml, map and conversion report
results/       logtest-run.txt from the run above
```
