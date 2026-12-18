# Pipeline rules

Checks that run in a build pipeline, on the change itself, before it reaches anyone's machine.

| Rule | Platform | What it flags |
|---|---|---|
| [`ai-assistant-settings-changed.yml`](github-actions/ai-assistant-settings-changed.yml) | GitHub Actions | A pull request that changes `.claude/settings.json`, `.claude/settings.local.json`, `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.vscode/settings.json`, `.vscode/tasks.json`, `.gemini/settings.json` or a Cursor project rule (`.cursor/rules/*.mdc`): the files that make an AI coding assistant or an editor run a hook, an MCP server or a task |

## AI assistant settings in a pull request

An attacker who gets a change merged into one of these files gets code run by a trusted tool on every machine that opens the repository: a Claude Code hook runs at the next session, an MCP server starts when the assistant does, and a VS Code task can run when the folder opens. GTIG advises reviewing changes to these files. The same write on a developer's machine is covered by the Sigma rules `file_event_win_`, `file_event_lnx_` and `file_event_macos_ai_assistant_settings_tampering`.

Copy the workflow to `.github/workflows/` in each repository, or to an organization's required workflows. It fails when a pull request touches one of the files and lists them in the job summary. Make it a required status check, so a reviewer decides, or add the same paths to `CODEOWNERS` so the right people are asked.

It runs on `pull_request_target`, so the check comes from the base branch: a pull request cannot change the check that reviews it. It reads only the list of changed files, through the API, with a read-only token, and never checks out or runs the pull request's code.

Other pipelines: the same check is one line over the change's file list, for example in GitLab CI or Azure Pipelines:

```bash
git diff --name-only "$BASE"...HEAD | grep -E '(^|/)(\.claude/settings(\.local)?\.json|\.mcp\.json|\.cursor/mcp\.json|\.cursor/rules/.+\.mdc|\.vscode/(mcp|settings|tasks)\.json|\.gemini/settings\.json)$' && exit 1 || true
```

Run it from pipeline configuration the change cannot edit, such as a GitLab compliance pipeline or an Azure DevOps required template; in a job defined in the same repository, the merge request can remove it.

`tests/pipeline/test_ai_assistant_settings.py` checks the pattern against matches and near misses, and that it names the same files as the Sigma rules.
