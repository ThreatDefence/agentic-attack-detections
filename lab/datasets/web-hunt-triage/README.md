# Which web hunt matches need review?

A scheduled documentation check and an unauthorized client can produce the same [hunt 13](../../../behaviors/sentinel/hunting/13-a-web-client-that-reads-the-answers-like-an-ai-agent.kql) match. This offline exercise asks whether the site's history and subsequent HTTP errors help an analyst decide which matches to review. It uses synthetic counts only and never changes the hunt or suppresses alerts.

Run from the repository root with Python 3.11 or later. Both commands use only the standard library.

```sh
python3 lab/datasets/web-hunt-triage/replay.py
python3 -m unittest discover -s lab/datasets/web-hunt-triage -v
```

## Read the result

| Policy | Queued | Benign queued | Benign set aside | Suspicious missed |
| --- | ---: | ---: | ---: | --- |
| Review all matches | 9 | 5 | 0 | None |
| Frequency and error rate | 6 | 3 | 2 | w07 |

Three reviews disappear. Two were routine, but **w07 needed investigation**. It has exactly the same visible counts as the approved run w01. A policy that sees only these counts has no evidence to tell them apart. Even an error spike has an innocent explanation in w06, a broken deployment.

## What is one case?

Each [case](cases.jsonl) represents a separate synthetic site with one matching five-minute window. The replay reads two positive [KQL fixtures](../../../tests/kql/fixtures/behaviors/hunting/13-a-web-client-that-reads-the-answers-like-an-ai-agent.jsonl) by name. The IIS example has four requests and the Application Gateway example has three. Both are API description bursts without page assets. The replay counts requests, distinct paths and HTTP errors in those rows. The [native tests](../../../tests/kql/README.md) check the actual hunt, including its other two signals and near misses. The replay requires the two fixtures to have `expected: true` and does not run KQL.

Each case adds synthetic context for its own site. No window contributes to another site's history.

- `prior_windows` counts earlier, comparable five-minute observation windows. `repeats` counts how many contained a burst on the same set of discovery paths.
- `prior_errors / prior_requests` gives the pooled site error rate over those earlier windows. Errors are 4xx and 5xx responses.
- `next_errors / next_requests` covers the whole site in the five minutes immediately **after** the burst window. The burst's own errors are excluded from both rates. Null counts mean collection was unavailable. This comparison requires waiting for follow-up.

For example, w01, w02 and w03 share the same IIS requests. The paths recur in seven of eight earlier windows for w01. Both w02 and w03 are new. Only w02 has an error spike. The first deployment in w03 stays in the queue as uncertain. The new site in w09 has no history at all.

## Scoring guide

1. Keep the KQL `expected` flag separate from [triage verdicts](labels.csv). The latter are proposed synthetic annotations. A reviewer should check each scenario against its independent evidence before any model run. Use `benign` for confirmed authorized activity, `suspicious` for a case warranting investigation and `unknown` when intent cannot be established. Do not derive verdicts from frequency or errors.
2. Use `--split dev` for the three development cases. Freeze the rule and labels before comparing on the nine `held_out` cases. The default report scores only this second split. These are public examples, so use fresh independently reviewed cases to measure performance in practice.
3. Review every match for the reference policy. For the baseline, return `uncertain` if there are fewer than five prior windows or either rate is unavailable. Send an increase of at least 20 percentage points to `review`. Otherwise use `set_aside` only if the same paths appeared in at least half of the earlier windows and the follow-up error rate is at most 10%. All other decisions are `uncertain`. These illustrative cutoffs are fixed for the exercise.
4. Count both `review` and `uncertain` toward the queue, including benign workload. Count a suspicious case marked `set_aside` as a miss and report its ID. Report any unknown verdict set aside separately. The script looks up verdicts only for scoring. The result measures a trade-off on these cases and says nothing about whether an AI generated the traffic.

## Optional offline model comparison

[Prepare blinded prompts and score local replies](MODEL.md) to compare a model with both policies on the same windows. The replay above needs no model. CI runs only the deterministic baseline tests.
