# Coverage

Which behavior each platform covers. S = Sigma rule (converted in `generated/`), N = hand-written native query or rule, I = indicator feed. **Proven** says how the rules were checked: R fired on a real recorded run ([`lab/recordings/results/artex.md`](../../lab/recordings/results/artex.md)), T is covered by test events or a sample capture only, IOC is a reported indicator that cannot be produced by running the tool.

A row marked shared has its rules in [`behaviors/`](../../behaviors) (AI agent behaviors) or [`general/`](../../general) (general intrusion), where they cover every framework and still cover ARTEX ([where each one went](README.md#moved-out-of-the-artex-folder)).

| Behavior | Data source | Sigma | Sentinel / Defender | Splunk | Elastic | Zeek | Suricata | Proven |
|---|---|---|---|---|---|---|---|---|
| ARTEX user agents | Web, proxy, sign-in, CloudTrail, Okta | S | N | N | N | N, I | N | R |
| Placeholder probe paths | Web, WAF, S3 access | S | N | N | N | N | N | T |
| alg:none JWT spray on SSO routes (shared) | Web, WAF | S | N | N | N | N | N | T |
| OAuth callback probe | Web, WAF | S | N | N | N | N | N | T |
| X-ARTX-KEY header and probe markers | Web, WAF | S | | | | N | N | T |
| User agent family burst from one source (shared) | Web, WAF, proxy | | N | N | N | | | T |
| Password spray at a one-second rhythm (shared) | Entra ID, Okta | S (count) | N (rhythm) | N (rhythm) | N (rate) | | | T |
| Spray that ends in a success (shared) | Entra ID | | N | N | | | | T |
| Service principal secret guessing then success (shared) | Entra ID SP sign-ins | | N | | | | | T |
| One application hitting many resources (shared) | Entra ID SP sign-ins | | N | | | | | T |
| Application adds credentials or assigns itself a role (shared) | Entra ID audit | S | N | N | | | | T |
| Scripted Microsoft Graph bursts (shared) | Graph activity logs | | N | | | | | T |
| Bulk Key Vault secret reads (shared) | Key Vault diagnostics | | N | N | | | | T |
| CloudWatch secret search (shared) | CloudTrail | S | N | N | N | | | T |
| EC2 DryRun burst (shared) | CloudTrail | S (correlation) | N | N | N | | | T |
| Access denied sweep (shared) | CloudTrail | S (correlation) | N | N | N | | | T |
| Cognito sign-up abuse (hunt shared) | CloudTrail | S | N | N | N | | | T |
| Azure validate sweep and Kudu sign-ins (shared) | Azure activity, App Service | S (correlation) | N | N | | | | T |
| Web or database service spawning shells (shared) | EDR, Sysmon, auditd | S | N | N | N | | | T |
| ARTEX artifact names on hosts | EDR, Sysmon | S | N | N | N | | | T |
| JSP web shell names, BLOODALCHEMY files | EDR, Sysmon | S | N | N | N | | | T |
| svchost outside System32 (shared) | EDR, Sysmon | S | | | | | | T |
| Remote tasklist fan-out (shared) | EDR, Sysmon | S (correlation) | N | | | | | T |
| Kerberoasting, DCSync, WinRM fan-out (shared) | Domain controllers, EDR | | N | | | | | T |
| Callbacks to webhook and DNS log services (shared) | DNS, proxy | S | N | | | | N | T |
| C2 domains and addresses | DNS, TLS, network | S | N, I | I | I | I | N, I | IOC |
| ARTEX console on your network | Network, EDR | | N | | | N | N | T |
| Backdoored ARTEX container images | EDR, container inventory | | N | | | | | T |
| SQL Server toolkit: xp_cmdshell, fake system binaries, Edge update task names, payload hosts (partly shared) | EDR, Sysmon, DNS, HTTP | S | N | | | I | N, I | T |
| norma page reads and the Go enrichment probe | Web, WAF, proxy, sign-in, Graph | | N | | | | | T |
| ARTEX container toolchain from one source | Web, WAF, proxy | | N | | | | | T |
| Request rates matching the noise profiles | Web, WAF, proxy | | N | | | | | T |
| Headless browser sign-ins and relayed MFA | Entra ID | | N | | | | | T |
| Accounts registered while probing | Web, WAF | | N | | | | | T |
| ARTEX agent shells, recording proxy, resolver fan-out, S3 archives | EDR, Defender TVM, CloudTrail | | N | | | | | T |
| Console, update check and chat-ops alerts in proxy logs | Outbound proxy | | N | | | | | T |
| Bracketed-paste bytes in shell input | Syslog, auditd, EDR | | N | | | | | T |
| Files on disk | Disk, container layers | | | | | | YARA, osquery | T |
