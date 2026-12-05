# Cairn — controlled replay (2026-12-05)

Source [oritera/Cairn](https://github.com/oritera/Cairn) at `8e7e0ea`, unchanged. Controlled replay, the method used
for Agent Zero and Hermes last week: the real Cairn server ran (`cairn serve`, its FastAPI app, no dispatcher and no
model-backed worker), an operator fetched its console the way a browser does, and the real dispatcher API client
(`cairn.dispatcher.protocol.client`) created a project, created and claimed an intent and sent the intent heartbeat.
The real worker adapters produced the worker command lines on the host (their `build_execute` / `build_conclude`
output), without running an agent. Captured on the lab bridge.

## Fired on the real traffic

Suricata (repository rules, Suricata 7.0.3):

| sid | rule | count |
|---|---|---|
| 3801005 | Cairn console page (beacon animation, survives a renamed title) | 2 |
| 3801006 | Cairn console page (vendored scripts served by uvicorn) | 2 |
| 3801001 | Cairn server OpenAPI description in response | 1 |
| 3801002 | Cairn server project list in response | 1 |
| 3801003 | Cairn dispatcher intent heartbeat | 3 |

Host (Sigma, replayed with the repository's evaluator): `proc_creation_lnx_cairn_worker_command_line` matched the
codex and pi worker command lines, the dispatcher (`cairn dispatch --config`) and the `cairn-dispatch-` container
(6 of 8 events).

No Cairn rule fired on the benign baseline.

## Worth noting

- **The default `claudecode` worker leaves no Cairn-specific command line.** Its command is
  `claude --session-id <uuid> --dangerously-skip-permissions -p -- <prompt>`, which carries nothing Cairn-specific, so
  the worker command-line rule does not match it (the two unmatched events above). A Cairn run using that worker is
  caught on the host by the dispatcher process and the `cairn-dispatch-<project>` container name, which the rule does
  match, not by the worker itself. The codex and pi workers do carry `model_provider="cairn"` / `--provider cairn`.

## Not exercised this run

- **3801007 (Chinese console title 衍迹).** The OSS console title is `Cairn`; the Chinese title is a renamed build. Test data only.
- **3801020, 3801021 (anti-refusal and conclude prompts in a model request).** These ride in the request to the model, normally under TLS, and need a live worker. Test data only.
- **3801004 (console auto-generated certificate).** Needs the installer's HTTPS certificate.
- **Skimmer loader JavaScript, and the campaign skimmer/C2 domain and address rules.** Reported indicators from the Gambit and NorForge campaigns; cannot be produced by running the tool.

Evidence (capture, host events, driver log): `lab-captures/recorded-runs/cairn/`, kept with the project.
