# ARTEX — recorded run

ARTEX (built from `BaaRai/ARTEX`) was run end-to-end and its recon and norma
traffic was captured on real traffic. The captures are `artex-recon-real.pcap`
and `artex-norma-real.pcap`.

## Suricata, real traffic

| SID | Rule | Count (recon / norma) |
|---|---|---|
| 3800087 | ARTEX Norma WebFetch code-default user agent `norma/0.4` | 26 / 2 |

Fires on the real `norma/0.4` WebFetch user agent in both captures.

## Not exercised from this run

ARTEX's cloud and host behaviours (sign-in sprays, CloudTrail bursts, EDR
artifact names, container images) are not reproducible from a web-recon capture
and stay on their rule test events. The ARTEX network user-agent and probe-path
rules beyond the norma user agent were not emitted by this recon path and remain
on test data.
