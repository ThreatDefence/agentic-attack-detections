# Coverage

Which behavior each platform covers. S = Sigma rule (converted in `generated/`), N = hand-written native query or rule, I = indicator feed. **Proven** says how the rules were checked: R fired on a real recorded run ([`lab/recordings/results/cyberstrikeai.md`](../../lab/recordings/results/cyberstrikeai.md)), T is covered by test events or a sample capture only, IOC is a reported indicator that cannot be produced by running the tool.

| Behavior | Data source | Sigma | Sentinel / Defender | Suricata | Zeek | YARA | Proven |
|---|---|---|---|---|---|---|---|
| Webshell manager user agent | Web, WAF, proxy | S | N | N | N | Y | T |
| Webshell OS probe `echo :OSPROBE_%OS%:END` | Web, EDR, network | S | N | N | N | Y | T |
| Console user agents (`CyberStrikeAI/<version>`) | Proxy | S | N | N | N | Y | T |
| Console certificate `CN=CyberStrikeAI` | Network, internet scans | | | N | N | | T |
| Implant headers, check-in paths and default user agent | Proxy, network | S | N | N | N | Y | R |
| Implant 5-second interval with no jitter | EDR | | N | | | | T |
| TCP implant magic `CSB1` | Network | | | N | N | | T |
| curl one-liner implant | EDR, disk | S | N | N | | Y | T |
| Persistence: SystemUpdate Run value and task | EDR, registry | S | N | | | | T |
| Persistence: @reboot cron and `.bashrc # cs` | EDR, disk | S | N | | | Y | T |
| Persistence: com.apple.systemupdate LaunchAgent | EDR, disk | S | N | | | Y | T |
| Compiled implant (build path, headers, persistence strings) | Disk, memory | | | | | Y | T |
| File names and hashes from real attacks | EDR | | N | | I | | IOC |
| Console host: binary, implant builds, listeners, data files | EDR, proxy | | N | | | Y | T |
| Reported servers and C2 addresses | Sign-in, proxy, firewall, DNS, CloudTrail | | N | N (generated) | I | | IOC |
| AWS credentials used at machine speed | CloudTrail | | N (behaviors) | | | | T |
