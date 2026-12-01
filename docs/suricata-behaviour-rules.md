# Suricata rules for speed and order

Most rules in this repository look for a string a framework sends: a user agent, a path, a prompt. An agent that changes its
strings, or works over HTTPS, passes them. What it cannot easily change is how it behaves: it scans faster than a person,
guesses names and paths from lists, tries one kind of attack after another, and makes a compromised server fetch a file or
call back.

[`behaviors/suricata/rates-and-sequences.rules`](../behaviors/suricata/rates-and-sequences.rules) holds 11 rules that alert
and 16 that only remember something for them. They count events per address, or check that two events happen in order. They
carry no framework name, because nothing in them is specific to one.

**These rules find behaviour, not agents.** A port scan is a port scan whether a model, a script or an administrator runs it.
Every rule is alert only and confidence Low, and ships in
[`agentic-attack-detections-hunting.rules`](https://github.com/ThreatDefence/agentic-attack-detections/releases/latest/download/agentic-attack-detections-hunting.rules),
not in the default download. Do not drop on them. Read an alert next to the other alerts from the same address.

**Every count comes from a recording.** [`lab/probing/`](../lab/probing/) runs nmap, ffuf, gobuster, dirb, nikto and sqlmap
against local targets and records what they send. Each count below is set under the slowest tool recorded, and the test suite
replays every recording against the rules. The same suite holds traffic that must stay quiet, listed under
[How they are tested](#how-they-are-tested).

## The rules

| SID | Alerts when | Counted per |
|---|---|---|
| 3801080 | 50 connections are refused (RST and ACK in answer to a SYN) in 10 seconds | the inside host that tried them |
| 3801081 | 30 new connections in a minute go to outside ports below 1024 that ordinary clients do not use | the inside host that opened them |
| 3801082 | the same, to inside addresses | the inside host that opened them |
| 3801089 | 60 new connections in a minute go to outside SSH, SMB, RDP or WinRM ports (22, 445, 3389, 5985, 5986) | the inside host that opened them |
| 3801090 | the same, to inside addresses | the inside host that opened them |
| 3801083 | 100 DNS answers in a minute say the name does not exist (NXDOMAIN) | the inside host that asked |
| 3801084 | 30 DNS lookups in a minute have a first label of 25 or more letters and digits | the inside host that asked |
| 3801085 | 100 answers of 404 leave your web servers in a minute | the outside client that receives them |
| 3801134 | one outside address sends your web servers three different kinds of attack in a minute | the outside address |
| 3801135 | a web server that received one of those attacks in the last two minutes downloads over HTTP from a bare IP address with curl, wget, certutil, PowerShell or a similar tool | the pair of addresses |
| 3801088 | a web server opens a connection to an outside address that sent it an HTTP request or a TLS ClientHello in the last five minutes | the pair of addresses |

3801120 to 3801133, 3801086 and 3801087 never alert. They set the marks that 3801134, 3801135 and 3801088 read.

A counting rule alerts once when the count is reached and stays quiet for the rest of that window, so a long scan gives one
alert per window and not one per packet. 3801135 and 3801088 alert once per pair of addresses per five minutes.

## Before you turn them on

**The counts are measured against tools, not against your network.** They sit under what the recorded tools send and above
what the ordinary traffic in the tests sends. No number fits every network, so expect to add a few suppress lines in the
first week.

**The rules need to see inside addresses.** Each count is kept per address. On a firewall that does NAT, the outside
interface shows one address for the whole network, and that address is usually not in `$HOME_NET`, so the scan and DNS rules
stay silent there. Run them on the inside interface.

**Set `$HOME_NET` and `$HTTP_SERVERS`.** The web rules read `$HTTP_SERVERS`, which Suricata sets to all of `$HOME_NET`
unless you change it. With the default they still work, and 3801135 and 3801088 then cover every inside host that received a
web request from outside.

**Leave out the hosts that do this for a living.** A NAT gateway or proxy inside `$HOME_NET`, a DNS resolver, a mail server,
a vulnerability scanner, a monitoring server and a configuration management server all cross these counts in normal work.
Take them out per rule in `threshold.config`:

```
# the vulnerability scanner at 10.0.5.20 may scan
suppress gen_id 1, sig_id 3801080, track by_dst, ip 10.0.5.20
suppress gen_id 1, sig_id 3801082, track by_src, ip 10.0.5.20
suppress gen_id 1, sig_id 3801090, track by_src, ip 10.0.5.20
# the resolver at 10.0.0.53 receives every NXDOMAIN for the network
suppress gen_id 1, sig_id 3801083, track by_dst, ip 10.0.0.53
suppress gen_id 1, sig_id 3801084, track by_src, ip 10.0.0.53
# the outside scanning service you pay for sends every kind of attack
suppress gen_id 1, sig_id 3801134, track by_src, ip 198.51.100.0/24
suppress gen_id 1, sig_id 3801085, track by_dst, ip 198.51.100.0/24
```

Use `by_dst` for 3801080, 3801083 and 3801085, where the counted host receives the packets, and `by_src` for the others.

**Change a count in the same file**, without editing the rule. A threshold line for a SID replaces the one in the rule:

```
threshold gen_id 1, sig_id 3801089, type both, track by_src, count 200, seconds 60
```

Both forms were checked on Suricata 7.0.3: the suppress line silences only the named host, and the threshold line moves the
count.

## An inside host scanning

The recordings changed these rules. Against closed ports nmap is as fast as expected: 1,000 refusals in under a second. But
most hosts on the internet sit behind a firewall that answers nothing, and against such a host nmap slows itself down:

| Recorded nmap scan of a host that drops packets | SYNs in 10 seconds | SYNs in a minute |
|---|---|---|
| Default scan (`-sS`) | 100 | 600 |
| Connect scan (`-sT`) | 110 | 640 |
| Aggressive timing (`-T4`) | 200 | 1,200 |

A browser opening a few heavy pages opens connections at that rate too. So a rule that counts all new connections either never fires on
the most common scan there is, or fires on browsers. The first version of this file had such a rule, and it is gone. What a
scan does that a browser does not is try ports nothing ordinary uses, and try the remote administration port of many hosts.
The rules count those.

### 3801080: refused connections

A closed port answers a SYN with RST and ACK. The rule counts those answers arriving at one inside host, wherever the closed
ports are. A default nmap scan of one host with closed ports collects 1,000 in under a second. At nmap's polite timing
(`-T2`) the same scan collects 25 every 10 seconds and stays under the count, which is the price of not alerting on software
that retries a dead server.

Also set off by: your own scanner, a monitoring system checking many closed ports, a client retrying a dead service in a
tight loop, peer-to-peer software working through a list of dead peers.

### 3801081 and 3801082: ports ordinary clients do not use

Counts new connections from one inside host to ports below 1024, leaving out the ports ordinary software uses: web, mail,
DNS, SSH, FTP, news, whois, rsync, and for inside destinations also directory, file sharing, printing, camera and plant
control ports. The exact lists are in the rule. 30 in a minute alerts.

A default nmap scan of one host that drops packets reaches 30 such connections in 13 to 19 seconds, and the scan stays
visible however many ports the target has open. In the tests a host opening 300 connections to outside port 443 in 10
seconds, peer-to-peer traffic on high ports, a load balancer opening 500 connections to its back ends and a domain
workstation making 120 directory, file and print connections all stay quiet.

Not seen: a scan of high ports only, or of only the ports left out. 3801080 still sees those when the ports are closed.

Also set off by: a vulnerability or asset scanner, a monitoring server that checks many services, and old software on a low
port that is not in the list. Add the port to the rule or suppress the host.

### 3801089 and 3801090: a sweep of remote administration ports

Counts new connections from one inside host to SSH, SMB, RDP and WinRM ports: 60 in a minute. A recorded sweep of 256
addresses for those four ports sent 600 SYNs a minute when the hosts dropped them and 1,024 in under a second when they
refused. An agent that has found credentials and tries them on every host makes the same traffic.

Suricata 7 and 8 cannot count different destinations in a rule, so 60 connections to one host count the same as one
connection to each of 60 hosts. In the tests 40 SSH connections to one host in a minute stay quiet.

Also set off by: configuration management and deployment servers (Ansible, a backup server, a patch server), a jump host,
a file server's clients on a very busy minute, and git over SSH in a build system that clones many repositories at once.
These are few and known, so suppress them by address.

A sensor at the edge of the network sees little inside to inside traffic. 3801082 and 3801090 only work where traffic
between inside segments passes Suricata.

## DNS bursts from one host

### 3801083: NXDOMAIN answers

Tools that look for subdomains ask for thousands of names from a word list, and nearly every answer is NXDOMAIN. Recorded
gobuster sent 9,102 lookups in under a second and 9,096 came back NXDOMAIN. The rule counts those answers arriving at one
inside host: 100 in a minute. A desktop produces a handful, from mistyped names and search suffixes.

The answer code is read from the DNS header in UDP port 53, because the `dns.rcode` keyword arrived in Suricata 8 and the
rules here are tested on 7. DNS over TCP, DNS over
TLS and DNS over HTTPS are not counted.

Also set off by: a resolver that forwards for the whole network, since every answer arrives at it. A mail server checking
block lists, where NXDOMAIN means "not listed". A log or security tool doing reverse lookups in bulk. A host with a broken
search suffix list.

### 3801084: long generated names

DNS tunnels and out-of-band callback tools carry data in the name, so the first label is long and has no word in it. The rule
counts lookups whose first label is 25 or more letters and digits with no hyphen: 30 in a minute from one host.

Also set off by: endpoint protection that looks up file hashes over DNS, some content delivery and tracking host names, and
the inside resolver when it forwards those lookups. A tunnel that keeps its labels short or adds hyphens is not counted.

A rule cannot count *different* names under one parent domain. The `subdomains` hunt over `eve.json`
[below](#what-a-rule-cannot-count) does.

## Probing a web server

These three rules read the HTTP request and answer, so they see plain HTTP only, or traffic decrypted before Suricata. Over
HTTPS they see nothing. The callback rule 3801088 further down does work for HTTPS servers, because it needs only the
ClientHello.

### 3801085: not-found answers

A tool guessing paths from a list gets 404 for nearly all of them. The rule counts 404 answers from your web servers to one
outside client: 100 in a minute.

| Recorded tool | Requests | Most in a minute | Answered 404 |
|---|---|---|---|
| ffuf | 4,614 in 5 seconds | 4,614 | 99% |
| gobuster | 4,615 in 20 seconds | 4,615 | 99% |
| dirb | 4,656 in 205 seconds | 1,364 | 98% |
| nikto | 2,755 in 121 seconds | 1,372 | 96% |

The slowest of them is 13 times over the count, which leaves room for a slower network than the lab's loopback.

Also set off by: a search engine crawling a site with many dead links, a page that refers to 100 missing files, a monitoring
service, many people behind one outside address. A server that answers every unknown path with 200 or a redirect gives
nothing to count. The share of failed answers over different paths is the `probing` hunt [below](#what-a-rule-cannot-count).

### 3801120 to 3801134: three kinds of attack from one address

A person testing one idea sends one kind of payload. An agent works through the list, and so does a scanner. Fourteen marker
rules each recognise one kind of attack in the URL, the body or a header:

| Kind | Examples of what is recognised |
|---|---|
| File read and path traversal | `../../`, `/etc/passwd`, `php://filter`, `/proc/self/environ`, `WEB-INF/web.xml`, `file:///` |
| SQL injection | `union select`, `' or '1'='1`, `and 5231=5231`, `sleep(`, `waitfor delay`, `information_schema`, `xp_cmdshell` |
| Server-side request forgery | `169.254.169.254`, `metadata.google.internal`, `/latest/meta-data`, `gopher://`, `=http://127.0.0.1` |
| Command injection | a shell separator (`;`, a pipe, `&&`, `$(` or a backtick) followed by `id`, `whoami`, `uname`, `cat /`, `ping -c`, `curl http://`, `nc -e` or `sleep 5` |
| Cross-site scripting | `<script>`, `javascript:alert`, `<img src=x onerror=`, `<svg onload=`, `alert(1)` |
| Template injection | `{{7*7}}`, `${7*7}`, `<%= 7*7 %>` |
| Unsigned token | a JSON web token whose header says `alg` is `none`, in the URL or in a header |

The exact patterns are in the rule file. A marker notes the kind against the sender for 60 seconds and counts once per kind,
so one kind sent a hundred times is one. 3801134 alerts when one address has shown three different kinds inside a minute.
One request that carries several kinds counts once.

What the recordings and tests show:

- **nikto fires it** about half a minute into its run, when it reaches its third kind of attack.
- **sqlmap alone does not**, because it sends one kind. Its first request carries three kinds at once to test for a
  firewall, and that request counts once. The framework rules and your other rule sets cover SQL injection on its own.
- **Ordinary requests that look a little like attacks do not count.** The tests send 36 of them together with two real
  kinds, and the rule stays quiet: `/search?q=union+square+hotels`, `/static/js/../css/site.css`,
  `/redirect?url=https://www.example.org/pricing`, `/calc?expr=7*7`, `/template?name={{username}}`, a signed token, a form
  field of `o'brien`, a JSON body with `Hello {{ user.name }}`, and so on.

Also set off by: a vulnerability scanner you pay for, a penetration test, a bug bounty hunter, and background scanning from
the internet, which tries every kind against every address. On a server facing the internet expect it to fire for those,
which is correct and not interesting. It is worth more on servers that should see none of it, and next to other alerts for
the same address.

Not seen: attacks spread over more than a minute per three kinds, attacks split across many source addresses, payloads
encoded twice or hidden in a format the patterns do not read, and anything over HTTPS.

Technical note for people editing the rules: a `threshold` or `detection_filter` does not gate `xbits` or `flowbits` in
Suricata, so "set a mark after N events" cannot be written. The markers use `xbits:isnotset` to fire once per kind and a
flowbit to hand that event to the rule that counts.

### 3801135: an attacked web server fetches a file

After a working exploit the payload usually downloads its next stage with whatever the server has. Each marker above also
notes the *server* as attacked for two minutes. 3801135 alerts when that server then makes an HTTP request of its own
with all three of:

- a destination outside the network,
- a `Host` header that is a bare IP address, with or without a port,
- a user agent of curl, Wget, Python-urllib, python-requests, CertUtil, BITS, Go-http-client, libwww-perl or PowerShell.

One attack request is enough to arm it. That is deliberate: a single request can be the exploit. The download is what makes
it rare, since a production web server seldom fetches from a bare address with a command-line tool at all.

In the tests it fires after a file read, a SQL injection in a form, a command injection and a request forgery, with curl,
certutil, PowerShell, Wget and python-requests, on ports 80, 8000 and 4444, up to 110 seconds after the attack. It stays
quiet with no attack before, an ordinary request before, 130 seconds between the two, a download from a host name, and a
download with a browser user agent.

Also set off by: a server that calls an internal tool or health check by bare outside address on a timer, while background
scanning from the internet keeps it marked as attacked. Suppress that pair of addresses.

Not seen: a download over HTTPS, a download by host name, a tool with a changed user agent, and an attack over HTTPS that
Suricata could not read. 3801088 below does not need to read either side.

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
received the visit, and go to the address that made it. A callback over UDP is not seen.

## Memory for the marks

The marks live in two of Suricata's tables. Marks per address (the kinds of attack, and "attacked") use the host table,
`host.memcap`, 32 MB by default. Marks per pair of addresses (the visit) use the pair table, `ippair.memcap`, 16 MB by
default. A site with very many different visitors every five minutes fills the pair table, and marks are then lost without
an error, so raise both values on a busy site.

## What a rule cannot count

Four ideas from the same feedback need hours of history, or a count of different values, which a rule in Suricata 7 or 8
does not have. They are hunts over stored logs.

[`general/suricata-eve/eve_hunts.py`](../general/suricata-eve/) reads Suricata's own `eve.json` and needs only Python:

| Hunt | Finds |
|---|---|
| `beacon` | One inside host connecting to one outside address and port at a steady interval, at least 20 times |
| `upload` | 50 MB or more sent to an outside address the host had not used before, within an hour after one of this repository's rules alerted on that host |
| `subdomains` | One inside host looking up 50 or more different names under one parent domain |
| `probing` | One client requesting 50 or more different paths from a web server with 80% or more answered 404, 401 or 403 |

Two more for Microsoft Sentinel and Defender:

- [`17-one-host-calling-one-outside-server-at-a-steady-interval.kql`](../general/sentinel/hunting/17-one-host-calling-one-outside-server-at-a-steady-interval.kql)
  measures the gaps between connections in `DeviceNetworkEvents`.
- [`18-outbound-volume-far-above-a-hosts-own-baseline.kql`](../general/sentinel/hunting/18-outbound-volume-far-above-a-hosts-own-baseline.kql)
  compares the last day with the busiest of the 14 days before, in `CommonSecurityLog`.

## How they are tested

[`tests/suricata/run_tests.py`](../tests/suricata/run_tests.py) writes the packets for each case and replays them through
Suricata 7.0.3:

- **Recordings.** Every recorded nmap scan is replayed twice, once at outside targets and once at inside targets, and each
  must raise exactly the rules it should. The same for the recorded ffuf, gobuster, dirb, nikto and sqlmap runs and the
  recorded gobuster DNS run.
- **At the count and one under.** Every counting rule is run at its count, where it must alert, and at one under, where it
  must not.
- **Traffic that must stay quiet.** 300 connections to outside port 443 in 10 seconds, peer-to-peer traffic on high ports, a
  load balancer opening 500 connections inside, a domain workstation making 120 directory, file and print connections, a
  mail server delivering, 40 SSH connections to one host, connection attempts that get no answer, lookups that resolve, long
  host names with hyphens as content delivery networks use, 100 pages that exist, and the 36 ordinary requests above.
- **Near misses for the kinds of attack.** One kind sent many times, two kinds, three kinds 40 seconds apart, three kinds
  from an inside address, and one request carrying three kinds.
- **Order.** The fetch rule and the callback rule are run with the two events in the right order, in the wrong order, too
  far apart, and with each condition missing in turn.

[`tests/eve/run_tests.py`](../tests/eve/run_tests.py) tests the hunts over `eve.json` end to end, with 18 cases.

The replay runs on one thread, so packets are inspected in the order they were written. With several threads Suricata can
inspect two connections of one test out of order, which changes the result of a test that depends on which came first.

Not tested: Suricata 8, live traffic, inline mode, and real agent frameworks driving the tools. The recordings are of the tools on their
own, over loopback, with default settings.
