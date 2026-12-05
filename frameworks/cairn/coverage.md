# Coverage

Which behavior each platform covers. S = Sigma rule (converted in `generated/`), N = hand-written native query or rule, I = indicator feed. **Proven** says how the rules were checked: R fired on a real recorded run ([`lab/recordings/results/cairn.md`](../../lab/recordings/results/cairn.md)), T is covered by test events or a sample capture only, IOC is a reported indicator that cannot be produced by running the tool.

| Behavior | Data source | Sigma | Sentinel / Defender | Suricata | Zeek | YARA | Proven |
|---|---|---|---|---|---|---|---|
| Published campaign addresses and domains | Network, DNS, proxy, sign-in, web | S (DNS) | N, I | N, I | I | | IOC |
| Coding agent in bypass mode starting attack tools | EDR | S | N | | | | T |
| Cairn worker and dispatcher command lines | EDR | S | N | | | | R (codex, pi, dispatcher, container; the default claudecode worker is caught by the dispatcher, not its own command line) |
| Cairn task snapshots, provider keys, competition skill | EDR, disk | S | N | | | Y | T |
| Cairn server listening or exposed | EDR, network | | N | N | | Y | R |
| Coding-agent CLIs calling model gateways from servers | Proxy | S | N | | | | T |
| Cairn prompts inside model requests | Decrypted traffic, AI gateway | | | N | | Y | T |
| Claude Code page reader next to scanning | Web, WAF | S | N | N | | | T |
| Kali worker toolchain from one source | Web, WAF, proxy | | N | N (ffuf) | | | T |
| One site probed through rotating proxies | Web, WAF | | N | | | | T |
| Configuration and backup file theft | Web, WAF | | N | | | | T |
| WSUS admin and sync API reached from outside | Web | S | N | N | | | T |
| Uploader shells, skimmer loaders, cron re-injection | EDR, disk, web content | | N | N (loader) | | Y | T |
| Card data staged, dumped and wiped | Database audit | | N | | | | T |
| Kerberos enumeration and SMB or WinRM fan-out | Domain controllers | | N | | | | T |
