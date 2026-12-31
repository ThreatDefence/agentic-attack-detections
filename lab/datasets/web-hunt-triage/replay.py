#!/usr/bin/env python3
"""Compare review queues for synthetic API description bursts from web hunt 13."""
import argparse
import csv
import json
from fractions import Fraction
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIXTURES = (HERE.parents[2] / "tests/kql/fixtures/behaviors/hunting" /
            "13-a-web-client-that-reads-the-answers-like-an-ai-agent.jsonl")
# Select known positives by name. The Kusto tests own the query and its expected results.
BURSTS = {
    "iis": ("robots, OpenAPI and GraphQL introspection with no assets, IIS",
            "W3CIISLog", "csUriStem", "scStatus"),
    "gateway": ("API description burst through Application Gateway",
                "AGWAccessLogs", "RequestUri", "HttpStatus"),
}
COUNTS = ("prior_windows", "repeats", "prior_requests", "prior_errors", "next_requests", "next_errors")
DECISIONS = ("review", "uncertain", "set_aside")


def bursts(path=FIXTURES):
    cases = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    for key, (name, table, uri, status) in BURSTS.items():
        matches = [case for case in cases if case["name"] == name]
        if len(matches) != 1 or matches[0]["expected"] is not True:
            raise ValueError(f"Check the hunt 13 fixture for {key}")
        rows = matches[0]["rows"][table]
        paths = {row[uri].split("?")[0].lower() for row in rows}
        yield key, {"burst_requests": len(rows), "distinct_paths": len(paths),
                    "burst_errors": sum(400 <= int(row[status]) < 600 for row in rows)}


def summary(case, templates):
    """Only counts reach the policies. Missing follow-up differs from zero errors."""
    counts = {key: case[key] for key in COUNTS}
    for requests, errors in (("prior_windows", "repeats"), ("prior_requests", "prior_errors"),
                             ("next_requests", "next_errors")):
        n, k = counts[requests], counts[errors]
        if requests == "next_requests" and n is None and k is None:
            continue
        if type(n) is not int or type(k) is not int or not 0 <= k <= n:
            raise ValueError(f"Invalid {requests} or {errors} in {case['id']}")
    if not counts["prior_windows"] and counts["prior_requests"]:
        raise ValueError("Prior requests without history")
    return {**templates[case["burst"]], **counts}


def load(split="held_out", cases=HERE / "cases.jsonl", labels=HERE / "labels.csv"):
    templates = dict(bursts())
    samples, verdicts, selected = {}, {}, []
    for line in cases.read_text(encoding="utf-8").splitlines():
        case = json.loads(line)
        key = case["id"]
        if not key or key in samples or case["split"] not in ("dev", "held_out"):
            raise ValueError(f"Invalid case or split for {key}")
        samples[key] = summary(case, templates)
        if case["split"] == split:
            selected.append(key)
    with labels.open(encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            key, verdict = row["id"], row["verdict"]
            if key in verdicts or verdict not in ("benign", "suspicious", "unknown") or not row["evidence"]:
                raise ValueError(f"Check the label for {key}")
            verdicts[key] = verdict
    if samples.keys() != verdicts.keys() or not selected:
        raise ValueError("Require one label per case and a nonempty split")
    return {k: samples[k] for k in selected}, {k: verdicts[k] for k in selected}


def baseline(s):
    """Compare the site's next five minutes with earlier windows, excluding the burst."""
    past, after = s["prior_requests"], s["next_requests"]
    if s["prior_windows"] < 5 or not past or not after:
        return "uncertain"
    prior_rate = Fraction(s["prior_errors"], past)
    next_rate = Fraction(s["next_errors"], after)
    if next_rate - prior_rate >= Fraction(20, 100):
        return "review"
    if 2 * s["repeats"] >= s["prior_windows"] and next_rate <= Fraction(10, 100):
        return "set_aside"
    return "uncertain"


def score(verdicts, decisions):
    """Score only after deciding. Abstentions still cost a review."""
    if verdicts.keys() != decisions.keys() or any(d not in DECISIONS for d in decisions.values()):
        raise ValueError("Require one valid decision per match")
    aside = {k for k, d in decisions.items() if d == "set_aside"}
    queued = verdicts.keys() - aside
    benign = {k for k, label in verdicts.items() if label == "benign"}
    return {
        "queued": len(queued),
        "uncertain": sorted(k for k, d in decisions.items() if d == "uncertain"),
        "benign_queued": len(queued & benign),
        "benign_set_aside": len(aside & benign),
        "suspicious_missed": sorted(k for k in aside if verdicts[k] == "suspicious"),
        "unknown_set_aside": sorted(k for k in aside if verdicts[k] == "unknown"),
        "decisions": decisions,
    }


def compare(samples, verdicts):
    return {
        "matches": len(samples),
        "review_all": score(verdicts, dict.fromkeys(samples, "review")),
        "frequency_and_errors": score(verdicts, {k: baseline(s) for k, s in samples.items()}),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--split", choices=("dev", "held_out"), default="held_out")
    split = parser.parse_args().split
    print(json.dumps({"split": split, **compare(*load(split))}, indent=2, sort_keys=True))
