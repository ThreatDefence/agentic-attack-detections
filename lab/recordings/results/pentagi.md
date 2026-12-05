# PentAGI — recorded run

PentAGI (built from `vxcontrol/pentagi` backend) was run and its Swagger
response was captured on real traffic. The capture is `pentagi-swagger-real.pcap`.

## Suricata, real server traffic

| SID | Rule | Count |
|---|---|---|
| 3802010 | PentAGI Swagger UI served | 1 |

Fires on the real `/api/v1/swagger/doc.json` response from the PentAGI backend.

## Not exercised from this run

Produced only from the binary backend, so the following remain on test data and
need the full docker-compose stack and/or the external update host:

- Console title and self-signed certificate `O=PentAGI` (`3802011`, `3802001/2`)
  — need the built React frontend served over HTTPS.
- Update check to `update.pentagi.com` (`3802003/4/12`) — the external host is
  blocked by the lab's egress policy.
- Console use through a proxy, worker ports 28000–29999, page-fetched-twice —
  need the running console and worker containers.

These are covered by the rule test events and unit tests, not by a recorded run.
