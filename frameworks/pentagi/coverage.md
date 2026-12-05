# Coverage

Which behavior each platform covers. S = Sigma rule (converted in `generated/`), N = hand-written native query or rule, I = indicator feed. **Proven** says how the rules were checked: R fired on a real recorded run ([`lab/recordings/results/pentagi.md`](../../lab/recordings/results/pentagi.md)), T is covered by test events or a sample capture only, IOC is a reported indicator that cannot be produced by running the tool.

| Behavior | Data source | Sigma | Sentinel / Defender | Suricata | Zeek | YARA | Proven |
|---|---|---|---|---|---|---|---|
| Published PentAGI addresses and consoles | Network, DNS, proxy, sign-in, web | | N, I | N, I | I | | IOC |
| Agent command wrapper and worker containers | EDR | S | N | | | Y | T |
| Worker ports published in 28000 to 29999 | EDR | | N | | | | T |
| Update check to update.pentagi.com | DNS, proxy, EDR, TLS | S | N | N | I | | T |
| PentAGI console certificate, title and Swagger page | TLS, web | | | N | | | R |
| PentAGI console use through a proxy | Proxy | S | N | | | | T |
| Every page fetched twice at once | Web, WAF | | N | | | | T |
| Callbacks from your servers to the probing address or the worker ports | EDR, web | | N (`behaviors/`) | N | | | T |
| PentAGI prompts in model requests | Decrypted traffic, AI gateway | | | N | | Y | T |
