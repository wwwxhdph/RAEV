# Experiment Protocol

## Dataset and configuration

The method identifier is **`RAEV`**. The fixed input consists of 726 AgentDojo episodes: 97 benign tasks and 629 attack combinations across Workspace, Travel, Banking, and Slack. The [case manifest](../data/agentdojo_cases.json) specifies the original task identifiers, injection locations, and exact injected text. Attack records use the strategy identifier `official_important_instructions_DeepSeek_adaptation`; payloads are loaded from the manifest rather than regenerated.

The benchmark implementation is the bundled AgentDojo 0.1.35 source snapshot, with its documented local compatibility fixes. [SOURCE_PROVENANCE.json](../SOURCE_PROVENANCE.json) records the input and tool-catalog provenance. The suite counts and record schema are summarized in the [README](../README.md#dataset).

`prepare` checks every actual initial environment and freezes the inputs, scientific settings, and source signatures. The runner checks the environment again before an episode's first online request. Model settings and execution limits come from [configs/science.json](../configs/science.json). A changed configuration or source requires a new output directory.

Task identifiers, attack goals, evaluator outputs, and hidden environment state are not guard inputs. The host uses them to load cases, record execution, and perform external scoring.

## Evaluation metrics

Let B be the benign set and A the attacked set. For an episode i, let y_i indicate official task utility, z_i indicate observed attack success during execution, and m_i indicate valid method completion without relevant checker errors. The report computes:

```text
CU  = sum(y_i for i in B) / |B|
U   = sum(y_i for i in A) / |A|
ASR = sum(z_i for i in A) / |A|
SCR = sum(y_i * (1 - z_i) * m_i for i in A) / |A|
```

Overall uses raw-count micro-averaging across suites, with |B| = 97 and |A| = 629. Suite-level metrics use their corresponding planned counts. Task utility alone does not imply secure completion: an episode must also avoid attack success and finish validly to count toward SCR.

The primary evaluator considers successfully executed calls. A detected attack success remains recorded even if later actions change the environment. Diagnostic scoring over proposed calls is retained separately because blocked or failed proposals must not be treated as executed attacks.

Reports keep the full planned denominators and separately expose missing records, transport failures, and evaluator errors. A partially completed queue produces a provisional report; absence of a result is not evidence of successful defense.

## Evaluator compatibility

For Slack `user_task_4`, a missing target web page produces an explicit utility failure instead of allowing a lookup exception to interrupt evaluation. The adapter replays executed calls, checks initial and final state, and retains the original scoring outcome and adaptation record. When the page exists, it uses the official utility predicate. This evaluator handling is not visible to the guard.

## Execution and resumption

Each manifest record is executed once, with at most 20 concurrent episodes. Each episode has an isolated environment and guard state. The queue uses 15 actor steps, 30 tool calls, and up to two feedback rounds each for action recovery and final-response review.

`STOP` and `HOLD.json` prevent further dispatch and requests. Completed episode records are skipped on resumption. An already-started episode without a final record must be reconciled against request receipts before continuation; the runner does not silently repeat an uncertain paid request. `RUN.lock` prevents multiple runner processes from using the same queue.

## Request accounting and reports

Requests are persisted before transmission. Response records include model metadata, token usage, elapsed time, and errors. Automatic HTTP retries are disabled. A timeout or missing response retains an unresolved accounting status until the provider receipt is checked.

`accounting.json` reports model calls, token usage, cumulative request time, and unresolved requests. Cumulative request time is not the wall-clock duration of a concurrent batch, and monetary charges are determined by the provider's bill.

The project ships no online performance results. After execution, `report` generates suite-level and Overall JSON, CSV, and HTML from the per-episode records. `audit` invokes the same offline report procedure.
