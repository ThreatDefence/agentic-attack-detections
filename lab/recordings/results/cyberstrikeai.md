# CyberStrikeAI — recorded run

CyberStrikeAI (Go C2, built from `Sycun/CyberStrikeAI`; the original AIPentest
repo is gone) was run and its implant check-ins were captured on real traffic.
The capture is `cyberstrikeai-implant-real.pcap`.

## Suricata, real implant check-ins

Replayed with the repository rules. The implant check-ins fire:

| SID | Rule | Count |
|---|---|---|
| 3804010 | X-Implant-Token request header leaving a host (CyberStrikeAI and NeuroSploit) | 7 |
| 3804011 | CyberStrikeAI implant session header with check-in | 7 |
| 3804013 | Truncated Chrome user agent leaving your network (CyberStrikeAI implant default) | 7 |
| 3812601 | Truncated Chrome user agent of AI pentest agents (shared) | 7 |
| 3801088 | Web server opened a connection to an address that sent it a request (behavioral) | 1 |

The real check-ins were captured over loopback, so the implant source address is
`127.0.0.1`; the rules match the request content regardless of address, confirmed
by replaying with `HOME_NET=any`. In production the source is the implanted host.

## Not exercised from this run

The console-side and TCP-beacon signals were not produced by the implant-only
capture and remain on test data:

- Console user agent `CyberStrikeAI/<version>` and console self-signed
  certificate `CN=CyberStrikeAI` (need the operator console served over TLS).
- Webshell manager user agent and `:OSPROBE_%OS%:END` probe (need the webshell
  manager driving a planted shell).
- TCP implant magic `CSB1` (needs the compiled beacon on the TCP listener).

These are covered by the rule test events and unit tests, not by a recorded run.
