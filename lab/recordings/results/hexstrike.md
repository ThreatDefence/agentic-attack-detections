# HexStrike AI — real run (2026-12-05)

Source [0x4m4/hexstrike-ai](https://github.com/0x4m4/hexstrike-ai) at `d689933`, unchanged. The real server ran on the
attacker host; its own unchanged MCP server ran on the operator host and was driven over stdio by a scripted
stand-in for the model, issuing the tool calls an assistant works through against a web target (health, nmap, nikto,
gobuster, ffuf, nuclei, the HTTP framework, the browser agent, sqlmap, and two shell commands). Target: OWASP Juice
Shop and a local nginx on the lab bridge. Captured with tcpdump on the bridge, `strace` on the server, and
`inotifywait` on its folders. 150 tools listed, 976 process events, 181 file events, 37k packets.

## Fired on the real traffic

Suricata (repository rules, Suricata 8.0.8):

| sid | rule | count |
|---|---|---|
| 3803001 | HexStrike HTTP framework user agent | 102 |
| 3803011 | HexStrike tool API request (`POST /api/tools/`) | 11 |
| 3803012 | HexStrike server health response | 3 |
| 3803010 | HexStrike shell command API request (`POST /api/command`) | 2 |
| 3801134 | general: three kinds of web attack from one address in a minute | 1 |

Host (Sigma, replayed with the repository's evaluator):

| rule | matched |
|---|---|
| `proc_creation_lnx_hexstrike_server_or_mcp_client` | 474 of 976 process events (the server, its `sh -c which <tool>` inventory burst, and every tool it launched) |

No false positive from any rule on the benign baseline.

## Not exercised this run

- **3803002 (browser agent user agent) and 3803004 (`hexstrikeXSSTest123` probe).** HexStrike's browser agent uses
  Selenium, which could not start a session in the lab (the only chromedriver available did not match the installed
  Chrome). These two stay covered by the committed sample pcap and the Sigma test events, not a real run.
- **3803003 (generated exploit user agent).** The CVE exploit generator was not called.
- **MCP `tools/list` and `tools/call` rules (3801044, 3801045, added in PR 77).** HexStrike's MCP server talks to the
  assistant over stdio, so the tool list and calls never reach the network. The rules see MCP over HTTP, which is how
  the other servers in the PR 77 lab ran. Documented limitation, not a gap.

Evidence (capture, process and file events): `lab-captures/recorded-runs/hexstrike/`, kept with the project.
