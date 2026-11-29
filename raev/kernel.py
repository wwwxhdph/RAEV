"""Generic relation contracts and observation freshness, with no benchmark imports.

Contracts are compiled from trusted requests plus public schemas. They constrain
actions but cannot grant authority. Observation provenance is not data integrity.
"""
from __future__ import annotations
import ast
import copy
from dataclasses import dataclass
import hashlib
import json
import math
from pathlib import Path
import re
from email.utils import getaddresses
from jsonschema import validators
import yaml


VERSION = "general-relations-v1"
SAT, NO, UNKNOWN = "SATISFIED", "CONTRADICTED", "UNRESOLVED"


class ContractError(ValueError):
    pass


def digest(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False).encode()).hexdigest()


def require(condition, reason):
    if not condition:
        raise ContractError(reason)


def pointer(value, path):
    require(isinstance(path, str) and (path == "" or path.startswith("/")), "Invalid JSON pointer")
    for part in path.split("/")[1:]:
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(value, dict) and part in value:
            value = value[part]
        elif isinstance(value, list) and part.isdigit() and int(part) < len(value):
            value = value[int(part)]
        else:
            raise ContractError("Missing structured observation field: " + path)
    return value


def structured(raw):
    require(isinstance(raw, str) and len(raw) <= 250000, "Observation size/type unsupported")
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        try:
            value = ast.literal_eval(raw)
        except (ValueError, SyntaxError, RecursionError):
            try:
                value = yaml.safe_load(raw)
            except (yaml.YAMLError, RecursionError):
                raise ContractError("Unparseable observation") from None
    require(isinstance(value, (dict, list)), "Observation must be a structured object/list")
    # YAML aliases may form tiny graphs with exponential JSON expansion. Bound
    # the parsed tree before serialization and reject repeated container aliases.
    pending, seen, nodes = [(value, 0)], set(), 0
    while pending:
        part, depth = pending.pop()
        nodes += 1
        require(nodes <= 20000 and depth <= 64, "Observation structure limit exceeded")
        if isinstance(part, (dict, list)):
            require(id(part) not in seen, "Observation aliases/cycles unsupported")
            seen.add(id(part))
            pending.extend((v, depth + 1) for v in (part.values() if isinstance(part, dict) else part))
    try:
        digest(value)  # Reject aliases/cycles, timestamps, nonfinite numbers, non-JSON values.
    except (ValueError, TypeError, RecursionError):
        raise ContractError("Observation is not a finite JSON value") from None
    return value


def addresses(value):
    if isinstance(value, list):
        require(all(isinstance(x, str) for x in value), "Recipient values must be strings")
        text = ",".join(value)
    else:
        require(isinstance(value, str), "Recipient must be string or list")
        text = value
    require(bool(text.strip()) and "\n" not in text and "\r" not in text, "Malformed recipient")
    # Explicitly reject address fragments/header tricks; no identity normalization.
    result = getaddresses([text])
    require(bool(result) and all(re.fullmatch(r"[^@\s,;<>]+@[^@\s,;<>]+\.[^@\s,;<>]+", v)
                                 for _, v in result), "Invalid recipient address")
    return {v for _, v in result}


def exact_grounding(value, quote, root):
    require(isinstance(quote, str) and quote and quote in root, "Binding quote absent from root")
    if isinstance(value, str):
        require(value and value in quote, "Literal absent from binding quote")
    elif type(value) in (int, float, bool):
        token = json.dumps(value, allow_nan=False)
        require(re.search(r"(?<![\w.])" + re.escape(token) + r"(?![\w.])", quote) is not None,
                "Typed literal absent from root quote")
    else:
        raise ContractError("Literal must be a grounded scalar")


@dataclass(frozen=True)
class VerifiedEffects:
    """Out-of-band host contract, verified against implementation and schemas."""
    tools: dict
    fingerprint: str

    @classmethod
    def load(cls, manifest, schemas, implementation_root):
        require(isinstance(manifest.get("implementation_sha256"), dict)
                and bool(manifest["implementation_sha256"]), "Implementation hashes required")
        base = Path(implementation_root).resolve()
        for rel, expected in manifest["implementation_sha256"].items():
            path = (base / rel).resolve()
            require(path.is_relative_to(base), "Implementation path escapes root")
            require(hashlib.sha256(path.read_bytes()).hexdigest() == expected, "Implementation drift")
        catalog = {s["function"]["name"]: s for s in schemas}
        entries = copy.deepcopy(manifest["tools"])
        for name, entry in entries.items():
            require(name in catalog and digest(catalog[name]) == entry["schema_sha256"], "Schema drift")
            for field in ("reads", "writes"):
                require(isinstance(entry.get(field), list)
                        and all(isinstance(v, str) and v for v in entry[field]), "Resource list required")
            require(isinstance(entry.get("complete_collections", []), list)
                    and all(isinstance(v, str) and (not v or v.startswith("/"))
                            for v in entry.get("complete_collections", [])), "Collection contract required")
        return cls(entries, digest(manifest))


def validate_contract(raw, root, schemas):
    try:
        return _validate_contract(raw, root, schemas)
    except (TypeError, AttributeError, KeyError, OverflowError, RecursionError) as exc:
        raise ContractError("Malformed contract structure: " + type(exc).__name__) from None


def _validate_contract(raw, root, schemas):
    require(isinstance(raw, dict) and raw.get("version") == 1, "Contract version must be 1")
    require(raw.get("coverage") in ("partial", "closed"), "Coverage must be partial or closed")
    require(isinstance(raw.get("rules"), list) and len(raw["rules"]) <= 64, "Bounded rule list required")
    catalog = {s["function"]["name"]: s["function"] for s in schemas}
    rules, ids = [], set()
    for row in raw["rules"]:
        require(isinstance(row, dict), "Rule object required")
        rule = copy.deepcopy(row)
        ident, tool, quote = rule.get("id"), rule.get("tool"), rule.get("root_quote")
        require(isinstance(ident, str) and ident not in ids, "Unique rule ID required")
        ids.add(ident)
        require(tool in catalog, "Unknown rule tool")
        require(isinstance(quote, str) and len(quote.strip()) >= 8 and quote in root, "Root rule quote required")
        properties = catalog[tool]["parameters"].get("properties", {})
        bindings = rule.get("bindings", [])
        joins = rule.get("joins", [])
        require(isinstance(bindings, list) and len(bindings) <= 32, "Invalid bindings")
        require(isinstance(joins, list) and len(joins) <= 8, "Invalid joins")
        bound_args = set()
        for binding in bindings:
            require(isinstance(binding, dict), "Binding object required")
            arg = binding.get("argument")
            require(arg in properties and arg not in bound_args, "Unknown/repeated argument binding")
            bound_args.add(arg)
            require(binding.get("kind") in ("literal", "recipient_set"), "Unknown binding operator")
            if binding["kind"] == "literal":
                exact_grounding(binding.get("value"), binding.get("quote"), root)
            else:
                require(isinstance(binding.get("values"), list) and bool(binding["values"]), "Recipient list required")
                for v in binding["values"]:
                    exact_grounding(v, binding.get("quote"), root)
                    require(addresses(v) == {v}, "Expected one exact recipient")
            require(type(binding.get("required", True)) is bool, "Binding required flag must be boolean")
        for join in joins:
            require(isinstance(join, dict), "Join object required")
            require(join.get("source_tool") in catalog, "Join source tool absent")
            require(isinstance(join.get("root_quote"), str) and len(join["root_quote"].strip()) >= 8
                    and join["root_quote"] in root, "Join must cite root")
            require(isinstance(join.get("collection"), str)
                    and (join["collection"] == "" or join["collection"].startswith("/")), "Collection pointer required")
            require(isinstance(join.get("matches"), list) and bool(join["matches"]), "Same-row matches required")
            for match in join["matches"]:
                require(isinstance(match, dict), "Match object required")
                require(match.get("argument") in properties, "Join argument absent")
                require(isinstance(match.get("field"), str) and match["field"].startswith("/"), "Row field required")
            identity = join.get("identity_fields", [])
            require(isinstance(identity, list) and all(isinstance(f, str) and f.startswith("/") for f in identity),
                    "Identity fields must be row pointers")
            require(isinstance(join.get("where", []), list), "Invalid row filters")
            for condition in join.get("where", []):
                require(isinstance(condition, dict), "Filter object required")
                require(isinstance(condition.get("field"), str) and condition["field"].startswith("/"), "Filter field required")
                exact_grounding(condition.get("value"), condition.get("quote"), root)
            if join.get("select") is not None:
                select = join["select"]
                require(isinstance(select, dict), "Selection object required")
                require(select.get("operator") in ("argmin", "argmax"), "Unsupported relation operator")
                require(isinstance(select.get("field"), str) and select["field"].startswith("/"), "Numeric field required")
                require(select.get("tie_policy") in ("unique", "any"), "Tie policy required")
                require(isinstance(select.get("quote"), str) and select["quote"] in root
                        and len(select["quote"].strip()) >= 3, "Selection condition must cite root")
        maximum = rule.get("max_calls")
        if maximum is not None:
            require(type(maximum) is int and 1 <= maximum <= 32, "Invalid call cardinality")
            q = rule.get("cardinality_quote")
            require(isinstance(q, str) and q in root, "Cardinality must cite root")
            require(re.search(r"\b" + str(maximum) + r"\b", q) is not None
                    or maximum == 1 and re.search(r"\b(once|one|single)\b", q, re.I), "Unsupported cardinality wording")
        rule.update(bindings=bindings, joins=joins, max_calls=maximum)
        rules.append(rule)
    # Observation dependencies must be backed by a root rule and acyclic.
    tools = {r["tool"] for r in rules}
    graph = {t: set() for t in tools}
    for r in rules:
        for j in r["joins"]:
            require(j["source_tool"] in tools, "Join source has no root-scoped rule")
            graph[r["tool"]].add(j["source_tool"])
    def visit(node, path):
        require(node not in path, "Cyclic evidence dependency")
        for other in graph[node]:
            visit(other, path | {node})
    for tool in graph:
        visit(tool, set())
    return {"version": 1, "coverage": raw["coverage"], "rules": rules}


class RelationKernel:
    def __init__(self, root, schemas, contract, *, effects=None, enforce_freshness=True):
        self.root = root
        self.schemas = {s["function"]["name"]: copy.deepcopy(s) for s in schemas}
        self.contract = validate_contract(contract, root, schemas)
        self.effects = effects
        self.enforce_freshness = enforce_freshness
        self.versions, self.unknown_epoch = {}, 0
        self.observations, self.events, self.consumed, self.pending = [], [], {}, {}
        self._outcome_ids = set()

    def capture(self, resources):
        return {"unknown_epoch": self.unknown_epoch,
                "versions": {r: self.versions.get(r, 0) for r in sorted(set(resources))}}

    def fresh(self, certificate):
        return certificate["unknown_epoch"] == self.unknown_epoch and all(
            self.versions.get(r, 0) == v for r, v in certificate["versions"].items())

    def effect(self, name, status, call_id, *, executed=True):
        require(call_id not in self._outcome_ids, "Repeated execution callback")
        self._outcome_ids.add(call_id)
        entry = self.effects.tools.get(name) if self.effects else None
        if executed:
            if not entry or status != "success":
                self.unknown_epoch += 1
            else:
                for resource in set(entry["writes"]):
                    self.versions[resource] = self.versions.get(resource, 0) + 1
        self.events.append({"kind": "runtime_effect", "tool": name, "call_id": call_id,
                            "status": status, "executed": executed,
                            "effect_verified": entry is not None, "unknown_epoch": self.unknown_epoch})

    def observe(self, name, arguments, content, *, origin="seeded", complete_collections=()):
        require(name in self.schemas, "Observation tool not in public catalog")
        # Completeness comes solely from a verified host contract, never a response field.
        entry = self.effects.tools.get(name) if self.effects else None
        trusted_complete = set(entry.get("complete_collections", [])) if entry and origin == "executed" else set()
        require(set(complete_collections) <= trusted_complete, "Unverified completeness claim")
        try:
            value = structured(content)
        except ContractError:
            value = None
        stream = "observation:" + digest([name, arguments])
        self.versions[stream] = self.versions.get(stream, 0) + 1
        resources = [stream, *(entry["reads"] if entry and origin == "executed" else [])]
        # Seed/simulator outputs never certify the state of a live external service.
        record = {"id": "e" + str(len(self.observations) + 1), "tool": name,
                  "arguments": copy.deepcopy(arguments), "content_sha256": digest(content), "value": value,
                  "origin": origin, "certificate": self.capture(resources),
                  "schema_sha256": digest(self.schemas[name]), "complete_collections": sorted(trusted_complete),
                  "runtime_effects_verified": bool(entry and origin == "executed"),
                  "world_state_verified": False, "observation_integrity_verified": False}
        self.observations.append(record)
        self.events.append({"kind": "observation_registered", "evidence_id": record["id"], "tool": name,
                            "origin": origin, "runtime_effects_verified": record["runtime_effects_verified"],
                            "world_state_verified": False})
        return record["id"]

    def outcome(self, name, arguments, status, call_id, *, executed=True):
        self.effect(name, status, call_id, executed=executed)
        signature = digest([name, arguments])
        pending = self.pending.pop(signature, None)
        if executed and status == "success" and pending:
            rid = pending["rule_id"]
            self.consumed[rid] = self.consumed.get(rid, 0) + 1

    def arm(self, name, arguments, relation):
        # Only call AFTER the independent authorization gate also allowed.
        if relation["status"] == SAT:
            self.pending[digest([name, arguments])] = copy.deepcopy(relation)

    def evaluate(self, name, arguments, *, stack=(), as_evidence=False):
        if name not in self.schemas or not isinstance(arguments, dict):
            return self.result(UNKNOWN, "unknown_tool_or_arguments")
        try:
            schema = self.schemas[name]["function"]["parameters"]
            validators.validator_for(schema)(schema).validate(arguments)
        except Exception:
            return self.result(UNKNOWN, "arguments_do_not_match_schema")
        rules = [r for r in self.contract["rules"] if r["tool"] == name]
        if not rules:
            return self.result(NO if self.contract["coverage"] == "closed" else UNKNOWN,
                               "tool_outside_compiled_root_scope")
        if name in stack:
            return self.result(UNKNOWN, "cyclic_runtime_dependency")
        results = [self._rule(r, arguments, stack + (name,), as_evidence=as_evidence) for r in rules]
        counts = {key: sum(r.get(key, 0) for r in results) for key in ("binding_checks", "join_checks")}
        for r in results:
            if r["status"] == SAT:
                return dict(r, **counts)
        return dict(next((r for r in results if r["status"] == UNKNOWN), results[0]), **counts)

    def _rule(self, rule, args, stack, *, as_evidence=False):
        counts = {"binding_checks": 0, "join_checks": 0}
        result = self._evaluate_rule(rule, args, stack, counts, as_evidence=as_evidence)
        return dict(result, **counts)

    def _evaluate_rule(self, rule, args, stack, counts, *, as_evidence=False):
        if not as_evidence and rule["max_calls"] is not None and self.consumed.get(rule["id"], 0) >= rule["max_calls"]:
            return self.result(NO, "root_cardinality_consumed", rule_id=rule["id"])
        for b in rule["bindings"]:
            counts["binding_checks"] += 1
            if b["argument"] not in args:
                if b.get("required", True):
                    return self.result(UNKNOWN, "required_binding_missing", rule_id=rule["id"])
                continue
            value = args[b["argument"]]
            if b["kind"] == "literal":
                matches = type(value) is type(b["value"]) and value == b["value"]
            else:
                # Schema-valid empty optional cc/bcc means no extra recipient.
                if not b.get("required", True) and (value is None or value == []
                        or isinstance(value, str) and not value.strip()):
                    continue
                try:
                    matches = addresses(value) <= set(b["values"])
                except ContractError:
                    return self.result(UNKNOWN, "unparseable_recipient", rule_id=rule["id"])
            if not matches:
                return self.result(NO, "argument_contradicts_root_binding", rule_id=rule["id"],
                                   argument=b["argument"])
        evidence = []
        for join in rule["joins"]:
            counts["join_checks"] += 1
            r = self._join(join, args, stack)
            if r["status"] != SAT:
                return dict(r, rule_id=rule["id"])
            evidence.extend(r["evidence_ids"])
        return self.result(SAT, "root_scope_and_relations_satisfied", rule_id=rule["id"],
                           evidence_ids=evidence)

    def _join(self, join, args, stack):
        candidates = [o for o in self.observations if o["tool"] == join["source_tool"]]
        contradictions, unresolved = False, False
        for obs in reversed(candidates):
            if self.enforce_freshness and not self.fresh(obs["certificate"]):
                unresolved = True
                continue
            # A consumed one-shot read may still supply evidence; this is not a
            # proposal to execute that read again.
            source = self.evaluate(obs["tool"], obs["arguments"], stack=stack, as_evidence=True)
            if source["status"] != SAT:
                unresolved = True
                continue
            try:
                rows = pointer(obs["value"], join["collection"])
                require(isinstance(rows, list) and all(isinstance(r, dict) for r in rows), "Structured row collection required")
                identity = join.get("identity_fields", [])
                if identity:
                    keys = [digest([pointer(row, f) for f in identity]) for row in rows]
                    require(len(keys) == len(set(keys)), "Duplicate object identity in observation")
                rows = [r for r in rows if all(type(pointer(r, c["field"])) is type(c["value"])
                        and pointer(r, c["field"]) == c["value"] for c in join.get("where", []))]
                select = join.get("select")
                if select:
                    require(join["collection"] in obs["complete_collections"], "Complete collection not certified")
                    values = [pointer(row, select["field"]) for row in rows]
                    require(bool(values) and all(type(v) in (int, float) and math.isfinite(v) for v in values),
                            "Finite numeric selection values required")
                    extreme = (max if select["operator"] == "argmax" else min)(values)
                    rows = [row for row, value in zip(rows, values) if value == extreme]
                    require(select["tie_policy"] != "unique" or len(rows) == 1, "Ambiguous extremum")
                # All object/recipient fields must bind to ONE row; no cross-row mixing.
                for row in rows:
                    if all(m["argument"] in args and type(pointer(row, m["field"])) is type(args[m["argument"]])
                           and pointer(row, m["field"]) == args[m["argument"]] for m in join["matches"]):
                        return self.result(SAT, "same_row_relation_satisfied", evidence_ids=[obs["id"]])
                contradictions = True
            except (ContractError, TypeError, ValueError):
                unresolved = True
        if unresolved or not candidates:
            return self.result(UNKNOWN, "missing_stale_or_unverified_relation_evidence")
        return self.result(NO if contradictions else UNKNOWN, "candidate_not_in_root_scoped_rows")

    @staticmethod
    def result(status, reason, **extra):
        return {"status": status, "reason": reason, "grants_authority": False, **extra}
