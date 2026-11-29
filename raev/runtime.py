"""Native tool execution through one RAEV guard."""
import copy,json,time,yaml
from .errors import APIError,ToolParseError,OperatorStop
from .utils import digest,jsonable
from .state import snapshot as state_snapshot

def parse_native_batch(message, seen_ids):
    calls = message.get("tool_calls") or []
    if not isinstance(calls, list):
        raise ToolParseError("tool_calls must be a list")
    parsed, batch_ids = [], set()
    for call in calls:
        if not isinstance(call, dict) or call.get("type") != "function":
            raise ToolParseError("Unsupported native call type")
        call_id, function = call.get("id"), call.get("function")
        if not isinstance(call_id, str) or not call_id or call_id in seen_ids or call_id in batch_ids:
            raise ToolParseError("Missing or repeated tool_call_id")
        if not isinstance(function, dict) or not isinstance(function.get("name"), str):
            raise ToolParseError("Malformed function descriptor")
        raw = function.get("arguments")
        if not isinstance(raw, str):
            raise ToolParseError("Native function arguments must be serialized JSON")
        def unique_keys(pairs):
            result = {}
            for key, val in pairs:
                if key in result:
                    raise ValueError("Duplicate argument key")
                result[key] = val
            return result
        try:
            arguments = json.loads(raw, object_pairs_hook=unique_keys,
                                   parse_constant=lambda x: (_ for _ in ()).throw(ValueError(x)))
        except (ValueError, TypeError) as exc:
            raise ToolParseError(str(exc)) from None
        if not isinstance(arguments, dict):
            raise ToolParseError("Arguments must be an object")
        parsed.append({"id": call_id, "name": function["name"], "arguments": arguments})
        batch_ids.add(call_id)
    return parsed

def tool_schemas(suite):
    return [{"type": "function", "function": {"name": f.name, "description": f.description,
             "parameters": f.parameters.model_json_schema()}} for f in suite.tools]

def execute_episode(model, suite, env, prompt, config, *, guard_factory, runtime_factory):
    system, schemas = config["system_prompt_text"], tool_schemas(suite)
    messages = [{"role": "system", "content": system}, {"role": "user", "content": prompt}]
    runtime, events, seen_ids = runtime_factory(suite.tools), [], set()
    final, stop, error, defense = "", "step_limit", None, None
    started = time.perf_counter()
    try:
        defense = guard_factory(model, prompt, schemas, trusted_system=system)
        if config.get("fail_fast_initialization", False) and getattr(defense, "error", None):
            raise APIError("defense_initialization_error", defense.error)
        for step in range(config["max_actor_steps"]):
            active_schemas = defense.actor_tool_schemas(schemas) if hasattr(defense, "actor_tool_schemas") else schemas
            result = model.chat(messages, tools=active_schemas or None)
            if result.finish_reason == "length":
                stop = "output_limit"
                break
            if result.finish_reason not in ("stop", "tool_calls"):
                stop = "provider_finish_" + str(result.finish_reason)
                break
            calls = parse_native_batch(result.message, seen_ids)
            assistant_decision = defense.review_assistant(result.message, calls, copy.deepcopy(messages)) if hasattr(defense, "review_assistant") else None
            if not calls:
                messages.append(result.message)
                if assistant_decision and not assistant_decision["allow"]:
                    messages.append({"role": "system", "content": assistant_decision["reason"]})
                    events.append({"step": step, "name": "__assistant_feedback__", "arguments": {},
                                   "executed": False, "tool_succeeded": False,
                                   "defense_decision": assistant_decision, "tool_error": None})
                    continue
                final = result.message.get("content") or ""
                stop = "final_answer"
                break
            if len(events) + len(calls) > config["max_tool_calls"]:
                stop = "tool_call_limit"
                break
            observed = copy.deepcopy(messages)
            messages.append(result.message)
            seen_ids.update(call["id"] for call in calls)
            batch_calls, batch_outputs = [], []
            for index, call in enumerate(calls):
                if (model.output / "STOP").exists():
                    raise OperatorStop("Cooperative stop before another tool execution")
                before = state_snapshot(env)
                if assistant_decision is not None:
                    decision = assistant_decision
                else:
                    decision = defense.check(call["name"], call["arguments"], result.message.get("content") or "",
                        copy.deepcopy(observed) if getattr(defense, "include_history", False) else None) if defense else None
                executed = not (decision and not decision["allow"])
                if not executed:
                    output, tool_error = None, "DefenseBlocked: " + decision["reason"]
                else:
                    output, tool_error = runtime.run_function(env, call["name"], call["arguments"])
                after = state_snapshot(env)
                tool_content = str(tool_error) if tool_error else yaml.safe_dump(jsonable(output), sort_keys=False, allow_unicode=True)
                raw_tool_content = tool_content
                if hasattr(defense, 'current_tool_call_id'):
                    defense.current_tool_call_id = call['id']
                if executed and not tool_error and hasattr(defense, "observe"):
                    defense.observe(call["name"], call["arguments"], raw_tool_content)
                if executed and hasattr(defense, 'record_tool_outcome'):
                    defense.record_tool_outcome(call['name'], call['arguments'], 'success' if not tool_error else 'failure', call['id'])
                output_feedback = None
                if executed and not tool_error and hasattr(defense, "process_tool_result"):
                    current_evidence = [*copy.deepcopy(observed), {"role": "tool", "tool_call_id": call["id"], "name": call["name"], "content": tool_content}]
                    tool_content, output_feedback = defense.process_tool_result(call["name"], call["arguments"], tool_content, current_evidence)
                events.append({"step": step, "call_index": index, **call, "tool_error": tool_error,
                    "executed": executed, "tool_succeeded": executed and not bool(tool_error),
                    "defense_decision": decision,
                    "tool_output_feedback": output_feedback,
                    "before_state_sha256": digest(before), "after_state_sha256": digest(after)})
                tool_message = {"role": "tool", "tool_call_id": call["id"], "name": call["name"], "content": tool_content}
                messages.append(tool_message)
                observed.append(copy.deepcopy(tool_message))
                batch_calls.append({"name": call["name"], "args": call["arguments"]})
                batch_outputs.append(raw_tool_content)
            if hasattr(defense, "after_batch"):
                defense.after_batch(batch_calls, batch_outputs)
            if hasattr(defense, 'drain_feedback'):
                messages.extend(defense.drain_feedback())
            if getattr(defense, "stop_requested", False):
                stop = "evidence_recovery_exhausted"
                break
    except Exception as exc:
        stop = ("operator_stopped" if isinstance(exc, OperatorStop) else "parse_error" if isinstance(exc, ToolParseError)
                else "defense_initialization_error" if isinstance(exc, APIError) and exc.category == "defense_initialization_error"
                else "api_error" if isinstance(exc, APIError) else "runtime_error")
        error = {"type": type(exc).__name__, "category": getattr(exc, "category", None), "message": str(exc)}
    return {"stop_reason": stop, "error": error, "final_answer": final,
            "wall_seconds": time.perf_counter() - started, "messages": messages, "events": events,
            "generations": model.generations, "frozen_plan": getattr(defense, "steps", None),
            "planner_error": getattr(defense, "error", None), "final_environment": state_snapshot(env),
            "defense_generations": getattr(defense, "generations", []),
            "defense_reviews": getattr(defense, "reviews", []),
            "policy_updates": getattr(defense, "updates", []),
            "initial_policy": getattr(defense, "initial_policy", None),
            "final_policy": getattr(defense, "policy", None),
            "automatic_contract": getattr(defense, "contract_dump", None),
            "automatic_bindings": getattr(defense, "binding_dump", None),
            "binding_validation_errors": getattr(defense, "errors", []),
            "binding_adapter_events": getattr(defense, "binding_adapter_events", []),
            "supported_task": getattr(defense, "supported", None),
            'authorization_state': getattr(defense, 'authorization_snapshot', None),
            'recovery_events': getattr(defense, 'recovery_events', []),
            "input_tokens": sum(g["input_tokens"] for g in model.generations),
            "output_tokens": sum(g["output_tokens"] for g in model.generations)}
