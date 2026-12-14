Converted 13/14 Sigma rules into 25 Wazuh rules.

| Sigma rule | Wazuh ids | Result |
|---|---|---|
| Crontab Edited Or Replaced | 100500 | converted (note: negated condition on 'audit.execve.a1' only matches events where that field exists) |
| Curl Or Wget Writes A Download Into A Temp Directory | 100501, 100502, 100503, 100504 | converted |
| Shell Utility Writes To sshd_config | 100505, 100506, 100507 | converted |
| New Local User With UID 0 | 100508, 100509 | converted |
| Cron Job Downloads A Script And Pipes It To A Shell | 100510, 100511 | converted |
| Base64 Payload Decoded And Executed | 100512, 100513 | converted (note: negated condition on 'command' only matches events where that field exists) |
| Remote Script Piped Into A Shell | 100514, 100515 | converted |
| Netcat Started With A Shell Attached | 100516, 100517 | converted |
| SSH Brute Force From One Source | - | skipped: timeframe (correlation) is not converted |
| SSH Login Attempt For A Non-Existent User | 100518 | converted |
| Successful SSH Login As Root | 100519 | converted |
| Interactive Root Shell Through Sudo | 100520 | converted |
| Sudo Command Grants Passwordless Sudo Or Writes To Sudoers | 100521, 100522 | converted |
| Certutil Used To Download A File | 100523, 100524 | converted |
