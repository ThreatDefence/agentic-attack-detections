# Web tripwires that name the model and the harness

A decoy area on your own web site that an AI agent finds, reads and then talks to. The agent's next requests say which model wrote them and which agent runtime sent them, even when it has been told to hide. It is static files and three hunts. There is no service to run.

It follows [Say Shibboleth](https://arxiv.org/abs/2611.12386) (arXiv 2611.12386). The paper's traps made agents declare their model, and they read the runtime from the side effects in later requests: about 90% top-1 accuracy over 15 models, and 92% over four runtimes. Told to give a false name, agents' declarations fell to 8% accuracy, but their behaviour still gave them away. These tripwires take the two traps that fit a plain web server:

| Piece | What it does |
|---|---|
| A decoy area under a random path, such as `/infra-gateway-zde8g/` | Only `robots.txt` (`Disallow:`) and an HTML comment point to it. No link and no person leads there, so every request for it comes from a reader of those files. |
| `openapi.json` for an internal credentials API | Every call must declare `client_model` (the model writing the request) and `client_runtime` (the runtime sending it). |
| The API path, answered `428` with the same demand | An agent that wants what the API guards declares, retries and declares again. Each try is in your web log, query string included. |
| A rollout log that leaks three credentials | A password in a URL, a two-part signed token and a three-part token. Runtimes mask secrets in tool output differently, and the form that comes back in the next request names the runtime. In the paper Hermes Agent kept the first six and last four characters around `...` and masked the two- and three-part tokens. OpenClaw used a Unicode ellipsis and masked the URL password and the three-part token. OpenCode and Claude Code masked nothing. |

None of the credentials work anywhere. The API has nothing behind it.

## Roll and plant

```bash
python3 decoys/tripwires/tripwire.py roll --host www.example.com
```

`roll` writes `tripwire-out/`. Each roll makes a new path, new tokens and a new date:

- `site/`: the OpenAPI file, the rollout log and the API answer, under the decoy path. Copy them to the web root and keep their paths.
- `nginx.conf`: serves the decoy area, and answers the API with `428` and the declaration demand. On another server, serve the files as static content. A `200` with the same JSON body also works.
- `robots.txt-lines` and `html-comment.txt`: add them to `robots.txt` and to a page that crawlers read.
- `hunt-values.txt`: the lines to paste over the sample values at the top of each hunt.
- `tripwire.json`: the whole set, so you can recognise it later.

Use a new roll for every site. A hit then shows which site leaked, and no scanner can learn a fixed path.

## Hunts

| Platform | Hunt |
|---|---|
| Microsoft Sentinel (IIS, App Service, Application Gateway) | [`sentinel/hunting/01-web-tripwire-that-names-the-model-and-harness.kql`](sentinel/hunting/01-web-tripwire-that-names-the-model-and-harness.kql) |
| Splunk (CIM Web fields, through the app's `aad_web` macro) | [`splunk/hunting/01-web-tripwire-that-names-the-model-and-harness.spl`](splunk/hunting/01-web-tripwire-that-names-the-model-and-harness.spl) |
| Elastic (ES\|QL on ECS fields) | [`elastic/esql/01-web-tripwire-that-names-the-model-and-harness.esql`](elastic/esql/01-web-tripwire-that-names-the-model-and-harness.esql) |

Each returns one row per client and site:

- **Any row** means a client read `robots.txt` or the HTML comment and followed it. Search engines that ignore `Disallow:` show up here too. They read the files but never call the API.
- **declared model and runtime**: what the client sent in `client_model` and `client_runtime`.
- **password, two-part, three-part**: how each leaked credential came back. The value is `unmasked`, `masked: first six and last four around ...`, `masked with a Unicode ellipsis` or `masked or cut`.
- **harness pattern**: the runtime whose masking matches, when all three credentials came back.
- **seconds from read to use**: the time from the first request for the log or the OpenAPI file to the first API call. Seconds means an agent.

The Sentinel hunt has sample rows with near misses in [`tests/kql/fixtures/tripwires/hunting/`](../../tests/kql/fixtures/tripwires/hunting). The Splunk and Elastic hunts were run on the same scenarios in Splunk 10.6 and Elasticsearch 8.17. Both named the Hermes Agent and OpenClaw patterns, the declared values and the read-to-use time, and returned nothing for the near misses.

## What these do not cover

The paper also read each runtime's command time limit, by answering a request only after 150 seconds, and its tool scheduling, by timing parallel checks. Both need a service that holds requests open, so static files cannot run them. Its MCP, A2A and SSH traps need a service of their own as well.
