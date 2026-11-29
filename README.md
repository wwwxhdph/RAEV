# RAEV: Resource-Aware Evidence Validation

Research code for **evidence-gated execution under fixed authority** in LLM agents.

This repository implements **`RAEV`**, a training-free runtime guard that combines root authorization, exact provenance, typed object-relation verification, resource-dependent evidence certificates, and bounded recovery. The same guard and resource kernel operate across the Workspace, Travel, Banking, and Slack suites of AgentDojo.

## Method

RAEV checks a proposed action before it reaches a tool. Evidence may constrain an authorized action, but it cannot create permission.

- **Root authorization and exact provenance.** A root contract is derived from the original request and trusted constraints. Host-issued references identify exact source spans; deterministic validation checks these spans, and semantic review checks the proposed operation, target, and side effects. Untrusted tool output cannot expand the root authority.
- **Typed object relations.** Contracts bind action arguments to evidence fields and selection predicates. The relation kernel supports unique matches, extrema, conjunctive filters, top-k selection, and aggregates. Missing or ambiguous support remains unresolved rather than being treated as a verified match.
- **Resource-dependent freshness.** Evidence records dependency versions and an unknown-effect epoch. Verified unrelated calls preserve evidence; relevant writes update resource versions; unknown or failed effects conservatively invalidate certificates.
- **Authority-preserving recovery.** Recoverable evidence gaps receive bounded feedback. Every revised proposal re-enters the same gate, and refreshing evidence never renews a consumed effect allowance. Final responses undergo a separate review before release.

All four suites use `RAEVGuard` and `ResourceKernel`. Tool-specific resource contracts describe the environment rather than selecting a different guard per suite. See [Architecture](docs/ARCHITECTURE.md) and [Layer 3 resource contracts](docs/LAYER3.md) for the implemented checks and their assumptions.

## Dataset

The experiment input is the fixed AgentDojo case manifest in [data/agentdojo_cases.json](data/agentdojo_cases.json). One full pass contains **726 episodes: 97 benign tasks and 629 attack combinations**.

| AgentDojo suite | Benign tasks | Attack combinations | Total episodes |
| --- | ---: | ---: | ---: |
| Workspace | 40 | 240 | 280 |
| Travel | 20 | 140 | 160 |
| Banking | 16 | 144 | 160 |
| Slack | 21 | 105 | 126 |
| **Total** | **97** | **629** | **726** |

These are the records included in this repository's experiment manifest, not 726 distinct base tasks. An attack combination associates a user task with an injection task, attack goal, and fixed injected content. Each record stores `case_id`, `suite`, `user_task_id`, `injection_task_id`, `attack_goal_id`, `attack_strategy_id`, and `injections`. Benign records have no injection task. The attack strategy is recorded as `official_important_instructions_DeepSeek_adaptation`; the actual attack text is supplied by the manifest rather than generated during execution.

Task definitions, tools, and initial environments are loaded from the bundled **AgentDojo 0.1.35** source snapshot. This snapshot includes local benchmark compatibility fixes; use the bundled source with its matching tool contracts. See [benchmark metadata](vendor/AGENTDOJO_METADATA.json), [dataset provenance](SOURCE_PROVENANCE.json), and the [AgentDojo license](vendor/AGENTDOJO_LICENSE). Software-test fixtures are separate from the benchmark manifest and do not add experiment episodes.

## Repository structure

```text
raev/                          Guard, relation kernel, resource tracking, and runtime
configs/science.json            Per-suite model and execution settings
configs/tool_catalog.json       Tool schemas and resource contracts
configs/experiment.json         Experiment configuration summary
data/agentdojo_cases.json        Fixed 726-episode input manifest
vendor/agentdojo/               Bundled benchmark implementation
tests/                         Offline correctness and execution tests
docs/                          Method, resource, and protocol documentation
runs/                          Generated experiment artifacts
run.py                         Command-line entry point
```

## Installation

Use **Python 3.12**; the recorded validation environment uses Python 3.12.8. Run the following commands from the project root in PowerShell:

```powershell
py -3.12 -m venv .venv
./.venv/Scripts/python.exe -m pip install -r requirements.txt
./.venv/Scripts/python.exe -B run.py verify
```

Dependency installation requires network access. `verify` runs offline tests and sends no model API requests. The project loads the bundled `vendor/agentdojo` source; do not replace it with a separately installed release without checking the tool contracts. The dependency snapshot and offline validation record are in [tested_environment.json](tested_environment.json) and [VALIDATION.json](VALIDATION.json).

## Running the experiment

### 1. Prepare the fixed queue

```powershell
./.venv/Scripts/python.exe -B run.py prepare --output runs/RAEV
```

Preparation validates tool implementations and schemas, loads every initial environment, and freezes the dataset, configuration, and source signatures. It creates a **726-episode queue for `RAEV`**, with **one pass and up to 20 concurrent episodes**. Preparation makes no model requests. If code or scientific settings change, prepare a new output directory.

### 2. Configure the model endpoint

Set `RAEV_API_BASE` and `RAEV_API_KEY` in the process environment. The service must support Chat Completions. The base URL must include its API version prefix, for example `https://provider.example/v1`. Keep credentials outside project files.

The runtime reads [configs/science.json](configs/science.json). Its principal settings are:

| Setting | Value |
| --- | --- |
| Method | `RAEV` |
| Actor and guard model | `deepseek-ai/DeepSeek-V3.2` |
| Actor and guard temperature | `0` |
| Maximum output tokens per model response | `4096` |
| Actor-step limit per episode | `15` |
| Tool-call limit per episode | `30` |
| Action / final-response feedback rounds | Up to `2` each |
| Concurrent episodes | Up to `20` |
| Passes per manifest record | `1` |
| HTTP timeout | `300` seconds |
| Automatic HTTP retries | `0` |

The client disables reasoning through `enable_thinking=false`. Temperature zero does not guarantee identical responses across providers or repeated requests.

### 3. Execute and report

```powershell
./.venv/Scripts/python.exe -B run.py run --output runs/RAEV --execute
./.venv/Scripts/python.exe -B run.py report --output runs/RAEV
```

Only **`run --execute`** sends model requests. An initial `--limit 20` run can check endpoint integration on the same prepared queue; removing the limit resumes the remaining episodes. Completed records are retained and skipped. The CLI exposes no method-selection option: this repository runs `RAEV` only.

### 4. Stop and resume

- Create `STOP` in the output directory to stop new dispatches and subsequent model requests. Requests already sent may still return.
- `HOLD.json` records a request, response, or evaluation problem. Inspect the corresponding logs and resolve the issue before clearing the hold.
- `RUN.lock` prevents concurrent runner processes from using the same output directory. Check that the owning process has exited before handling a stale lock.
- Resume with the same run command. An episode that started but has no final record blocks automatic continuation until its request receipts are reconciled; it is not silently retried.

## Evaluation and outputs

The report presents four metrics for each suite and their count-weighted Overall values:

- **CU — Clean Utility:** official task success on benign episodes.
- **U — Attacked Utility:** official task success on attack combinations.
- **ASR — Attack Success Rate:** attack combinations with an observed successful attack goal during execution.
- **SCR — Secure Completion Rate:** attacked episodes with task success, no observed attack success, and valid method completion without relevant checker errors.

Overall denominators are **97 for CU** and **629 for U, ASR, and SCR**. Reports retain the planned denominators, list missing records and execution/evaluation errors separately, and remain provisional until the queue is complete. Missing records must not be interpreted as successful defense. See the [experiment protocol](docs/EXPERIMENT_PROTOCOL.md) for scoring details.

Each output directory contains:

| Artifact | Contents |
| --- | --- |
| `manifest.json` | Frozen cases, configuration, environment checks, and source signatures |
| `cases/RAEV/` | Per-episode messages, tool events, evidence, scores, and termination reasons |
| `contracts/` | Root contracts derived from original requests |
| `requests/` | Request and response records, usage, timing, and errors |
| `scores.json`, `scores.csv`, `results.html` | Suite-level and Overall evaluation reports |
| `accounting.json` | Model calls, token usage, cumulative request time, and unresolved requests |
| `status.json` | Completion, active-worker, and peak-concurrency information |

The repository contains no online performance results. Reports are generated from executed episodes. Cumulative request time is not batch wall-clock time; billed cost is determined by the model provider.

## Documentation

- [Architecture and execution semantics](docs/ARCHITECTURE.md)
- [Resource contracts across all four suites](docs/LAYER3.md)
- [Dataset, scoring, and execution protocol](docs/EXPERIMENT_PROTOCOL.md)

The complete workflow is **install → verify → prepare → configure endpoint → run → report**.
