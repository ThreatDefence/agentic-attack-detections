# Suricata rules for speed and order

Most rules in this repository look for a string a framework sends: a user agent, a path, a prompt. An agent that changes its
strings, or works over HTTPS, passes them. What it cannot easily change is how it behaves: it scans faster than a person,
guesses names and paths from lists, and makes a compromised server call back to it.

[`behaviors/suricata/rates-and-sequences.rules`](../behaviors/suricata/rates-and-sequences.rules) holds nine rules that count
events per address or check the order of two events. They carry no framework name, because nothing in them is specific to one.

**These rules find behaviour, not agents.** A port scan is a port scan whether a model, a script or an administrator runs it.
Every rule is alert only and confidence Low, and ships in
[`agentic-attack-detections-hunting.rules`](https://github.com/ThreatDefence/agentic-attack-detections/releases/latest/download/agentic-attack-detections-hunting.rules),
not in the default download. Do not drop on them. Read an alert next to the other alerts from the same address.

## The rules

| SID | Alerts when | Counted per |
|---|---|---|
| 3801080 | 50 connections are refused (RST and ACK in answer to a SYN) in 10 seconds | the inside host that tried them |
| 3801081 | 200 new connections to outside addresses are opened in 10 seconds | the inside host that opened them |
| 3801082 | 100 new connections to inside addresses are opened in 10 seconds | the inside host that opened them |
| 3801083 | 50 DNS answers say the name does not exist (NXDOMAIN) in 60 seconds | the inside host that asked |
| 3801084 | 30 DNS lookups in 60 seconds have a first label of 25 or more letters and digits | the inside host that asked |
| 3801085 | 30 answers of 404 leave your web servers in 60 seconds | the outside client that receives them |
| 3801088 | a web server opens a connection to an outside address that sent it an HTTP request or a TLS ClientHello in the last 5 minutes | the pair of addresses |

3801086 and 3801087 never alert. They set the five-minute mark that 3801088 reads.

A counting rule alerts once when the count is reached and stays quiet for the rest of that window, so a long scan gives one
alert per window and not one per packet. 3801088 alerts once per pair of addresses per five minutes.

## Before you turn them on

**The counts are starting points.** They are set from how scanning tools behave, a long way above what one person at a
keyboard produces. They are not measured against production traffic, and no number fits every network. Expect to tune them.

**The rules need to see inside addresses.** Each count is kept per address. On a firewall that does NAT, the outside
interface shows one address for the whole network, and that address is usually not in `$HOME_NET`, so the scan and DNS rules
stay silent there. Run them on the inside interface.

**Set `$HOME_NET` and `$HTTP_SERVERS`.** 3801085 to 3801088 read `$HTTP_SERVERS`, which Suricata sets to all of `$HOME_NET`
unless you change it. With the default they still work, and 3801088 then covers every inside host that received a web request
from outside.

**Leave out the hosts that do this for a living.** A NAT gateway or proxy inside `$HOME_NET`, a DNS resolver, a mail server,
a vulnerability scanner, a monitoring server and a load balancer all cross these counts in normal work. Take them out per rule
in `threshold.config`:

```
# the vulnerability scanner at 10.0.5.20 may scan
suppress gen_id 1, sig_id 3801080, track by_dst, ip 10.0.5.20
suppress gen_id 1, sig_id 3801082, track by_src, ip 10.0.5.20
# the resolver at 10.0.0.53 receives every NXDOMAIN for the network
suppress gen_id 1, sig_id 3801083, track by_dst, ip 10.0.0.53
suppress gen_id 1, sig_id 3801084, track by_src, ip 10.0.0.53
```

Use `by_dst` for 3801080, 3801083 and 3801085, where the counted host receives the packets, and `by_src` for the others.

**Change a count in the same file**, without editing the rule. A threshold line for a SID replaces the one in the rule:

```
threshold gen_id 1, sig_id 3801081, type both, track by_src, count 500, seconds 10
```

Both forms were checked on Suricata 7.0.3: the suppress line silences only the named host, and the threshold line moves the
count.

## What each rule counts, and what else sets it off

### 3801080: refused connections

A closed port answers a SYN with RST and ACK. The rule counts those answers arriving at one inside host, wherever the closed
ports are, inside or outside. 50 in 10 seconds is a host knocking on doors: a default nmap scan of one host tries 1,000 ports.
A person meets a refused connection now and then. Software whose server is down retries, but a few times in 10 seconds, not 50.

It does not see scans of hosts that silently drop the SYN, which is what most firewalls do. 3801081 and 3801082 count the
attempts for that reason.

Also set off by: your own scanner, a monitoring system checking many closed ports, a client retrying a dead service in a
tight loop, peer-to-peer software working through a list of dead peers.

### 3801081: new outbound connections

Counts SYN packets from one inside host to outside addresses: 200 in 10 seconds, answered or not. A browser opening a heavy
page opens tens of connections. A scanner opens hundreds a second.

Suricata 7 cannot count distinct destinations in a rule, so 200 connections to one address count the same as one connection
to each of 200 addresses. A load test or a download tool with many parallel connections crosses the count too.

Also set off by: a proxy or NAT gateway inside `$HOME_NET`, a web crawler, peer-to-peer software, a mail server on a busy
day, a load test.

### 3801082: new connections inside the network

The same count for inside to inside traffic, at 100 in 10 seconds. Of the nine, this is the rule most likely to need a
suppress line on day one. A reverse proxy or load balancer opening connections to its back ends, an application server that
opens a database connection per request, a monitoring server and a backup server all open more than 10 connections a second
to inside addresses. Suppress those by address. What is left is workstations and servers that have no reason to.

A sensor at the edge of the network sees little inside to inside traffic. The rule only works where traffic between inside
segments passes Suricata.

### 3801083: NXDOMAIN answers

Tools that look for subdomains ask for thousands of names from a word list, and nearly every answer is NXDOMAIN. The rule
counts those answers arriving at one inside host: 50 in a minute. A desktop produces a handful, from mistyped names and search
suffixes.

The answer code is read from the DNS header in UDP port 53, because the `dns.rcode` keyword arrived in Suricata 8 and the
rules here are tested on 7. DNS over TCP, DNS over TLS and DNS over HTTPS are not counted.

Also set off by: a resolver that forwards for the whole network, since every answer arrives at it. A mail server checking
block lists, where NXDOMAIN means "not listed". A log or security tool doing reverse lookups in bulk. A host with a broken
search suffix list.

### 3801084: long generated names

DNS tunnels and out-of-band callback tools carry data in the name, so the first label is long and has no word in it. The rule
counts lookups whose first label is 25 or more letters and digits with no hyphen: 30 in a minute from one host.

Also set off by: endpoint protection that looks up file hashes over DNS, some content delivery and tracking host names, and
the inside resolver when it forwards those lookups. A tunnel that keeps its labels short or adds hyphens is not counted.

### 3801085: not-found answers

A tool guessing paths from a list gets 404 for nearly all of them. The rule counts 404 answers from your web servers to one
outside client: 30 in a minute.

It reads the HTTP status, so it sees plain HTTP only, or traffic decrypted before Suricata.

Also set off by: a search engine crawling a site with many dead links, a page that refers to 30 missing files, a monitoring
service, many people behind one outside address. A server that answers every unknown path with 200 or a redirect gives
nothing to count.

### 3801086 to 3801088: a web server calls back to its visitor

A web server answers connections. It rarely opens one, and almost never to an address that has just visited it. When an
exploit works, that is what happens next: the payload opens a reverse shell to the attacker, or fetches its next stage from
the same address.

- 3801086 and 3801087 mark a pair of addresses for five minutes when an outside address sends an inside server an HTTP
  request or a TLS ClientHello. They never alert.
- 3801088 alerts when that server sends a SYN to the same outside address while the mark is set.

Three details that were tested:

- **The mark is set from the packet, not from the parsed request.** Suricata hands a parsed request to the rules only when
  more traffic follows in the same direction. A request that starts a shell is often never answered, and in a test a marker
  written as an `http` rule was not set in time for that case. The markers here read the bytes of the packet, and the tests
  include a request and a ClientHello that get no answer.
- **TLS counts as a visit.** The request inside TLS cannot be read, but the ClientHello can, so the rule works for HTTPS
  servers without decryption.
- **Order matters.** A server that connects out first and is visited afterwards does not alert.

Connections to port 25 are left out, because a mail server writes back to the servers that write to it.

Also set off by: a partner whose system calls your API and receives your calls from one address, webhooks in both directions,
servers that federate with each other, a server that fetches a link a visitor has just posted from the visitor's own address,
back-channel calls to a single sign-on provider, and visitors behind a NAT address that also hosts a service your server uses.
Suppress the pairs you know.

Limits: the mark lasts five minutes, so a callback later than that is missed. The callback has to come from the address that
received the visit, and go to the address that made it. A callback over UDP is not seen. The marks live in Suricata's table
of address pairs, which is 16 MB by default (`ippair.memcap`). A server with very many distinct visitors every five minutes
fills it, and marks are then lost without an error, so raise the value on a busy site.

## What a network sensor cannot count

Two ideas from the same feedback need history that a rule in Suricata 7 does not have, so they are hunts over stored logs:

- **Beaconing.** An implant checks in on a timer, hour after hour. Seeing that takes the gaps between many connections of one
  host to one server.
  [`17-one-host-calling-one-outside-server-at-a-steady-interval.kql`](../general/sentinel/hunting/17-one-host-calling-one-outside-server-at-a-steady-interval.kql)
  measures them in `DeviceNetworkEvents`.
- **Unusual outbound volume.** "Unusual" needs each host's own baseline.
  [`18-outbound-volume-far-above-a-hosts-own-baseline.kql`](../general/sentinel/hunting/18-outbound-volume-far-above-a-hosts-own-baseline.kql)
  compares the last day with the busiest of the 14 days before, in `CommonSecurityLog`.

## How they are tested

[`tests/suricata/run_tests.py`](../tests/suricata/run_tests.py) writes the packets for each case and replays them through
Suricata 7.0.3:

- Every counting rule is run at its count, where it must alert, and at one under, where it must not.
- Near misses for each rule: connection attempts that get no answer do not count as refusals, lookups that resolve do not
  count as NXDOMAIN, a first label of 24 characters or one with hyphens does not count as generated, pages that exist do not
  count as not found, and a scan arriving from outside does not count as an inside host scanning.
- The callback rule is run after an HTTP request and after a TLS ClientHello, each answered and unanswered. It must stay
  quiet when the server connects out first, connects to a different address, connects back on port 25, when the visitor only
  opened a connection or spoke SSH, and when the visitor is an inside host.

The replay runs on one thread, so packets are inspected in the order they were written. With several threads Suricata can
inspect two connections of one test out of order, which changes the result of a test that depends on which came first.

Not tested: Suricata 8, live traffic, and inline mode. The rules use no keyword that is new in Suricata 8.
