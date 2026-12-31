# Compare a local model with the two review policies

This optional experiment uses files only. It makes no network calls, installs no packages and runs no model itself. The commands refuse to run in CI. Use a local model with networking disabled and only the synthetic cases supplied here.

## Prepare a batch

First have a human reviewer check the proposed verdicts in [labels.csv](labels.csv) against the [scoring guide](README.md#scoring-guide). Settle disagreements before running a model. Use `--split dev` in a separate directory to try prompts, then freeze the prompt, version, settings and number of runs before scoring the held-out cases.

From the repository root, choose a new directory outside the checkout. Replace the two example values with the model name and the exact local weights revision, including quantization if applicable.

```sh
tool=lab/datasets/web-hunt-triage/model_eval.py
batch=../web-hunt-results
python3 "$tool" prepare "$batch" --model 'local-model-name' --version 'weights-revision' --runs 3
```

Each run includes each held-out match once. The export shuffles the entire batch and assigns each request a fresh random ID.

- Keep `private.json` with the scorer. It maps IDs to cases and runs and records the prompts and reference verdicts.
- Give the offline runner only `prompts.jsonl`. The runner should pass just the `prompt` field to the model in a fresh context for each request. There are no case names, labels, rationales, previous answers or baseline decisions in the prompt. The nine numeric or null fields are the same inputs available to the baseline.

## Collect replies

Have the runner write one JSON object per line to `answers.jsonl`. Copy the opaque ID from each request and use the raw reply for `decision`. For example, if your offline machine already has `llama-cpp-python` and a local chat model in GGUF format, save the following as `run_local.py` alongside a copy of `prompts.jsonl`. Run `python3 run_local.py /path/to/model.gguf` there. Keep the private file on the scoring machine.

```python
import json
import sys
from llama_cpp import Llama

model = Llama(model_path=sys.argv[1], n_ctx=2048)
with open("prompts.jsonl", encoding="utf-8") as prompts, open("answers.jsonl", "x", encoding="utf-8") as out:
    for line in prompts:
        request = json.loads(line)
        result = model.create_chat_completion(
            messages=[{"role": "user", "content": request["prompt"]}],
            temperature=0.2, max_tokens=32,
        )
        reply = result["choices"][0]["message"]["content"]
        print(json.dumps({"id": request["id"], "decision": reply}), file=out)
```

The three accepted answers are `review`, `uncertain` and `set_aside`. Whitespace at either end and case are ignored. Other replies count as uncertain and appear in `invalid_replies`. Keep failures visible. A missing reply, duplicate ID or ID from another batch stops scoring. Return the answers in any order. Keep the original batch files unchanged.

## Score every run

Copy `answers.jsonl` back into the batch directory on the scoring machine.

```sh
python3 "$tool" score "$batch" "$batch/answers.jsonl" > "$batch/report.json"
python3 -m unittest discover -s lab/datasets/web-hunt-triage -p 'test_model_eval.py' -v
```

The report includes the model name, version, run count, split, exact prompts, reference verdicts, both baselines and each run's decisions and scores. The tests use stub replies. Record the local runner, chat template and sampling settings alongside the report. Keep the same settings across runs and report every run, including misses and invalid replies. Repeating one case measures variability and does not increase the number of independent cases.

The scorer checks the exported batch, prompt text, summaries and verdicts against the preparation record. It cannot verify what an external runner actually sent to a model. Identical summaries can have different verdicts. No model result here establishes intent or authorizes blocking.
