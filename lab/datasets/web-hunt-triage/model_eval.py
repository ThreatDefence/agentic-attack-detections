#!/usr/bin/env python3
"""Prepare blinded prompts and score a local model's answers. File I/O only."""
import argparse
import json
import os
import secrets
from pathlib import Path

import replay

PROMPT = """You are triaging a synthetic web hunt match. A client fetched API descriptions
without page assets in a five-minute burst. Decide whether it needs human review.
The first three counts describe that burst. Prior windows are comparable five-minute
windows on the same site. Repeats count prior windows with the same discovery paths.
Prior requests and errors are pooled across those windows. Next requests and errors
are site totals in the five minutes after the burst. Errors are HTTP 4xx and 5xx.
Null means missing. Consider recurrence and changes in error rates. A new deployment
can also be benign. Do not infer the client's identity.
Reply with one word only: review for suspicious activity, set_aside for routine
activity, or uncertain for insufficient or conflicting evidence. Uncertain cases
receive human review.
"""


def prompts(samples):
    return {k: PROMPT + json.dumps(s, sort_keys=True) for k, s in samples.items()}


def prepare(directory, model, version, runs, split):
    if runs < 1 or not model.strip() or not version.strip():
        raise ValueError("Supply a model, version and positive run count")
    samples, verdicts = replay.load(split)
    texts = prompts(samples)
    jobs = [(run, key) for run in range(1, runs + 1) for key in samples]
    secrets.SystemRandom().shuffle(jobs)
    # The runner sees opaque IDs only. Keep the mapping and reference answers private.
    key_map = {secrets.token_hex(16): job for job in jobs}
    plan = {"model": model, "version": version, "runs": runs, "split": split,
            "prompts": texts, "verdicts": verdicts, "jobs": key_map}
    directory.mkdir(parents=True, exist_ok=False)
    (directory / "private.json").write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
    with (directory / "prompts.jsonl").open("w", encoding="utf-8") as out:
        for token, (_, key) in key_map.items():
            print(json.dumps({"id": token, "prompt": texts[key]}), file=out)


def answers(path, jobs):
    """Reject incomplete batches. Keep malformed model replies in the review queue."""
    decisions, invalid = {}, []
    with path.open(encoding="utf-8") as f:
        for line in f:
            row = json.loads(line)
            token, reply = row["id"], row["decision"]
            if token not in jobs or token in decisions:
                raise ValueError("Unknown or duplicate response ID")
            decision = reply.strip().lower() if isinstance(reply, str) else ""
            if decision not in replay.DECISIONS:
                invalid.append(token)
                decision = "uncertain"
            decisions[token] = decision
    if decisions.keys() != jobs.keys():
        raise ValueError("Missing responses. Supply one answer per prompt.")
    return decisions, invalid


def evaluate(directory, responses):
    plan = json.loads((directory / "private.json").read_text(encoding="utf-8"))
    samples, verdicts = replay.load(plan["split"])
    if plan["prompts"] != prompts(samples) or plan["verdicts"] != verdicts:
        raise ValueError("Prompts, inputs or labels changed since preparation")
    jobs = plan.pop("jobs")
    with (directory / "prompts.jsonl").open(encoding="utf-8") as f:
        batch = [json.loads(line) for line in f]
    if batch != [{"id": t, "prompt": plan["prompts"][k]} for t, (_, k) in jobs.items()]:
        raise ValueError("The exported batch changed since preparation")
    decisions, invalid = answers(responses, jobs)
    by_run = {run: {} for run in range(1, plan["runs"] + 1)}
    for token, (run, key) in jobs.items():
        if run not in by_run or key in by_run[run]:
            raise ValueError("Invalid run or repeated case in private mapping")
        by_run[run][key] = decisions[token]
    results = []
    for run, outputs in by_run.items():
        flagged = sorted(jobs[t][1] for t in invalid if jobs[t][0] == run)
        results.append({"run": run, "invalid_replies": flagged, **replay.score(verdicts, outputs)})
    return {**plan, **replay.compare(samples, verdicts), "model_results": results}


def main():
    if os.getenv("CI"):
        raise SystemExit("The optional model evaluation is for local use only")
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    export = commands.add_parser("prepare", help="Write a fresh blinded batch")
    export.add_argument("directory", type=Path)
    export.add_argument("--model", required=True)
    export.add_argument("--version", required=True)
    export.add_argument("--runs", required=True, type=int)
    export.add_argument("--split", choices=("dev", "held_out"), default="held_out")
    score = commands.add_parser("score", help="Print both baselines and every model run")
    score.add_argument("directory", type=Path)
    score.add_argument("responses", type=Path)
    args = parser.parse_args()
    try:
        if args.action == "prepare":
            prepare(args.directory, args.model, args.version, args.runs, args.split)
        else:
            print(json.dumps(evaluate(args.directory, args.responses), indent=2, sort_keys=True))
    except (OSError, KeyError, ValueError, TypeError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
