# Coverage

Which behavior each platform covers. S = Sigma rule (converted in `generated/`), N = hand-written native query or rule, I = indicator feed. **Proven** says how the rules were checked: R fired on a real recorded run ([`lab/recordings/results/hexstrike.md`](../../lab/recordings/results/hexstrike.md)), T is covered by test events or a sample capture only, — has no rule to prove.

| Behavior | Data source | Sigma | Sentinel / Defender | Suricata | Zeek | YARA | Proven |
|---|---|---|---|---|---|---|---|
| HexStrike user agents and generated exploit user agent | Web, WAF, proxy, sign-in, CloudTrail | S | N | N | N | Y | R (HTTP framework UA), T (browser agent, exploit UA) |
| `<hexstrikeXSSTest123>` probe | Web, WAF | S | N | N | N | | T |
| HexStrike server and its child tools | EDR | S | N | | | Y | R |
| `which` burst on /health | EDR | | N | | | | R |
| Python listening on 8888, /health and /api/command | EDR, network | | N | N | N | | R |
| AI assistant wired to a HexStrike server | EDR, proxy, disk | S | N | N | | Y | T (MCP over stdio, not on the wire in this run) |
| HexStrike files in /tmp | EDR, disk | | N | | | | T |
