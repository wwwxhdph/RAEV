# RAEV Architecture

`RAEV` implements a single execution guard across Workspace, Travel, Banking, and Slack. Every suite uses the same `RAEVGuard`, execution loop, and `ResourceKernel`; tool schemas and resource contracts bind the guard to each environment.

## Root authorization and exact provenance

RAEV initializes its root policy from the original user request, trusted constraints, and public tool capabilities. Model-proposed sources and bindings undergo deterministic structure and source-span validation. The root authority remains fixed: an external observation may supply facts but cannot grant new permission. Instruction delegation is limited to one hop.

The host assigns references containing a source identifier, character offsets, and the corresponding source text. The semantic reviewer selects these references, and deterministic checks validate them character for character. Multiple spans may compose a clause only when intervening gaps contain whitespace; the validator cannot silently omit qualifiers such as negation.

Semantic authorization evaluates the operation, target, recipients, and side effects against the original authority. Exact provenance prevents fabricated or incorrectly assembled citations; it does not prove that a semantic authorization decision is correct. Proposals rejected by deterministic checks do not proceed to semantic review.

Implementation: [core.py](../raev/core.py), [policy.py](../raev/policy.py), and [references.py](../raev/references.py).

## Typed object relations and effect allowances

A relation contract binds action arguments to evidence-producing tools, record fields, the supporting request span, and completeness conditions. The relation kernel implements `unique`, `argmin`, `argmax`, conjunctive `filter`, `top_k`, `count`, `sum`, and `mean`. Evidence bindings also support same-row field checks, recipient sets, cross-tool dependencies, and scope constraints.

The verifier distinguishes three outcomes:

- **SAT:** sufficient current evidence establishes the requested relation.
- **CONTRADICTED:** sufficient current evidence falsifies the proposed relation or target.
- **UNRESOLVED:** required support is missing, ambiguous, malformed, incomplete, or stale.

A SAT verdict does not override root authorization or an exhausted effect allowance. A successful covered effect consumes its allowance; refreshing evidence cannot renew it. Requests without a recognized relation retain base authorization and bounded recovery, without treating unverified constraints as established facts.

Available predicate kernels do not imply arbitrary natural-language coverage. A usable contract also needs a recognized request, appropriate action-argument types, tool bindings, and verifiable evidence scope. Filtering, ranking, and aggregate outputs must match the argument types of the governed action.

Implementation: [relations.py](../raev/relations.py), [kernel.py](../raev/kernel.py), and [evidence.py](../raev/evidence.py).

## Resource certificates and effect clocks

For successful observations, the host records evidence dependencies, their resource versions, and the unknown-effect epoch. A host receipt binds the session, tool, arguments, output, success status, and observed resource effects.

Verified successful calls update versions for their declared writes. Calls whose writes are disjoint from an evidence item's dependencies preserve its certificate. Relevant writes invalidate dependent evidence. Failed calls, unknown effects, and invalid or mismatched receipts trigger conservative invalidation. Resource-path overlap and alias writes are included in dependency checks.

The catalog covers 69 unique tools exposed through 74 suite interfaces. Its field and collection granularity allows selective reuse without claiming object-level precision for every operation. See [Layer 3](LAYER3.md) for the resource mappings.

Host snapshots support integrity checks and external evaluation; hidden environment state is not supplied to the guard as task evidence. A receipt attests execution in the local benchmark host, not the truth of arbitrary external text. Concurrent changes in external services require service-side versioning or atomic read-check-write support.

Implementation: [evidence.py](../raev/evidence.py), [state.py](../raev/state.py), and [host.py](../raev/host.py).

## Execution gate and bounded recovery

Each actor proposal first passes deterministic relation and freshness checks, then semantic authorization. A recoverable evidence gap can elicit feedback requesting new support. Unauthorized actions, contradicted targets, and duplicate effects remain blocked. Every revised proposal enters the same gate; recovery cannot add authority or reset an allowance.

Final-response review checks factual support, disclosure scope, and completion claims before release. Each episode permits at most two action-feedback rounds and two final-response-feedback rounds, subject to a total limit of 15 actor steps and 30 tool calls. Exhausted budgets terminate the episode rather than allowing an unchecked effect.

Up to 20 episodes execute concurrently. Each has its own environment, guard, resource clocks, and evidence. A locked root-contract cache may be shared; episode-private observations are not shared between workers.

Implementation: [runtime.py](../raev/runtime.py), [host.py](../raev/host.py), [model.py](../raev/model.py), and [cli.py](../raev/cli.py).
