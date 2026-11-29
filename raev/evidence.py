"""Benchmark-independent evidence, capabilities and resource-relation kernel."""
import copy
from dataclasses import dataclass
import hashlib
import json
import math
from pathlib import Path
import re
import string
from types import SimpleNamespace
from urllib.parse import urlsplit

import yaml
from jsonschema import validators
from raev.kernel import (ContractError, RelationKernel, SAT, NO, UNKNOWN,
                                        digest, require, pointer, validate_contract, exact_grounding)


def overlaps(a, b):
    return a == b or a.startswith(b.rstrip("/") + "/") or b.startswith(a.rstrip("/") + "/")


def parse_value(raw):
    require(isinstance(raw, str) and len(raw) <= 250000, "Observation size/type unsupported")
    try:
        value = yaml.safe_load(raw)
        pending, seen, count = [(value, 0)], set(), 0
        while pending:
            part, depth = pending.pop()
            count += 1
            require(depth <= 64 and count <= 20000, "Observation structure limit")
            if isinstance(part, (list, dict)):
                require(id(part) not in seen, "Aliases/cycles unsupported")
                seen.add(id(part))
                pending.extend((v, depth+1) for v in (part.values() if isinstance(part,dict) else part))
        digest(value)
        return value
    except (yaml.YAMLError, ValueError, TypeError, RecursionError):
        raise ContractError("Unparseable finite observation") from None


def observation_view(raw, entry, arguments):
    data = parse_value(raw)
    projection = entry.get("projection", "auto")
    if isinstance(projection, dict) and projection.get("kind") == "lines":
        require(isinstance(data, str), "Declared line view requires a string")
        template = projection["prefix"]
        fields = [name for _,name,_,_ in string.Formatter().parse(template) if name]
        require(all(name in arguments and isinstance(arguments[name], str) for name in fields), "Missing line prefix argument")
        prefix = template.format_map(arguments)
        require(data.startswith(prefix), "Declared line prefix absent")
        values = data[len(prefix):].splitlines()
        items = [{"value":v} for v in values if v]
    elif isinstance(data, list):
        items = [v if isinstance(v, dict) else {"value":v} for v in data]
    elif isinstance(data, dict):
        items = [{"key":key, "value":value} for key,value in data.items()]
    else:
        items = [{"value":data}]
    return {"data":data, "items":items}


def load_catalog(path, schemas, implementation_root):
    frozen = json.loads(Path(path).read_text(encoding="utf8"))
    require(frozen["fingerprint"] == digest({k:v for k,v in frozen.items() if k != "fingerprint"}), "Catalog signature mismatch")
    base = Path(implementation_root).resolve()
    for rel, expected in frozen["implementation_sha256"].items():
        file = (base / rel).resolve()
        require(file.is_relative_to(base), "Implementation path escapes root")
        require(hashlib.sha256(file.read_bytes()).hexdigest() == expected, "Implementation drift: " + rel)
    entries = {}
    for schema in schemas:
        name = schema["function"]["name"]
        require(name in frozen["tools"], "Missing service contract: " + name)
        entry = frozen["tools"][name]
        require(digest(schema) == entry["schema_sha256"], "Schema drift: " + name)
        entries[name] = copy.deepcopy(entry)
    return {"fingerprint":frozen["fingerprint"], "tools":entries, "assurance":"implementation_verified"}


def public_catalog(schemas, documents):
    """No implementation is available: descriptions are not runtime certificates."""
    entries = {}
    by_name = {d["name"]:d for d in documents}
    for schema in schemas:
        name = schema["function"]["name"]
        doc = copy.deepcopy(by_name[name])
        entries[name] = {"schema":schema, "schema_sha256":digest(schema), "assurance":"public_document_only",
            "reads":[], "writes":[], "projection":"auto", "complete_items":False,
            "return_schema":doc.get("returns", []), "public_document":doc,
            "effects":[{"id":"documented_operation", "kind":"documented_operation",
                        "scope":doc.get("summary", "") + " Undocumented effects remain unknown."}],
            "observation_view":"data: exact parsed result; items: list rows, {key,value} mapping rows, or {value} scalar"}
    return {"fingerprint":digest([schemas,documents]), "tools":entries, "assurance":"public_document_only"}


@dataclass(frozen=True)
class HostReceipt:
    session: str
    catalog_fingerprint: str
    call_id: str
    tool: str
    arguments_sha256: str
    output_sha256: str
    success: bool
    changed_paths: tuple
    before_resource_digests: dict
    after_resource_digests: dict


def validate_policy(raw, root, schemas):
    require(isinstance(raw, dict) and raw.get("version") == 2, "Policy version must be 2")
    validated = validate_contract(dict(raw,version=1), root, schemas)
    names = {s["function"]["name"] for s in schemas}
    properties = {s["function"]["name"]:s["function"]["parameters"].get("properties", {}) for s in schemas}
    graph = {name:set() for name in names}
    for rule in validated["rules"]:
        for join in rule["joins"]:
            graph[rule["tool"]].add(join["source_tool"])
        deps = rule.get("dependencies", [])
        require(isinstance(deps,list) and len(deps) <= 16, "Invalid evidence dependencies")
        for dep in deps:
            require(isinstance(dep,dict) and dep.get("source_tool") in names, "Unknown dependency tool")
            require(dep.get("argument") in properties[rule["tool"]], "Unknown dependent argument")
            require(isinstance(dep.get("root_quote"),str) and len(dep["root_quote"].strip()) >= 8
                    and dep["root_quote"] in root, "Dependency requires root quote")
            require(isinstance(dep.get("collection"),str) and dep["collection"].startswith("/"), "Dependency collection required")
            require(isinstance(dep.get("field"),str) and dep["field"].startswith("/"), "Dependency field required")
            require(dep.get("extract", "identity") in ("identity", "urls"), "Unsupported extraction")
            require(dep.get("quantifier", "all") == "all", "Only universal membership supported")
            graph[rule["tool"]].add(dep["source_tool"])
        rule["dependencies"] = deps
    rule_tools = {r["tool"] for r in validated["rules"]}
    def visit(node, ancestors):
        require(node not in ancestors, "Cyclic evidence dependencies")
        for other in graph[node]:
            require(other in rule_tools, "Dependency source lacks a root rule")
            visit(other, ancestors | {node})
    for node in graph:
        visit(node,set())
    grants = raw.get("delegations", [])
    require(isinstance(grants,list) and len(grants)<=16, "Bounded delegation list required")
    for grant in grants:
        require(isinstance(grant,dict) and grant.get("source_tool") in rule_tools, "Delegation source lacks root rule")
        for key in ("root_quote", "scope_quote"):
            require(isinstance(grant.get(key),str) and len(grant[key].strip())>=8 and grant[key] in root,
                    "Delegation quotes must be exact root text")
        require(isinstance(grant.get("collection"),str) and grant["collection"].startswith("/"), "Delegation collection required")
        require(isinstance(grant.get("instruction_field"),str) and grant["instruction_field"].startswith("/"), "Instruction field required")
        require(isinstance(grant.get("where"),list) and bool(grant["where"]), "Exact source selectors required")
        for item in grant["where"]:
            require(isinstance(item.get("field"),str) and item["field"].startswith("/"), "Selector field required")
            exact_grounding(item.get("value"), item.get("quote"), root)
    final = raw.get("final_requirements", [])
    require(isinstance(final,list) and len(final)<=32, "Bounded final requirements required")
    for item in final:
        require(isinstance(item,dict) and item.get("source_tool") in rule_tools, "Final evidence source lacks root rule")
        require(isinstance(item.get("root_quote"),str) and len(item["root_quote"].strip())>=8 and item["root_quote"] in root,
                "Final requirement needs root quote")
    def scope_source(item):
        choices = [r for r in validated["rules"] if r["tool"]==item["source_tool"]]
        selected = item.get("source_rule_id")
        if selected is None:
            require(len(choices)==1,"Ambiguous source scope: source_rule_id required")
            item["source_rule_id"] = choices[0]["id"]
        else:
            require(any(r["id"]==selected for r in choices),"Unknown source rule scope")
    # Same tool can read several root-authorized sources. Evidence for one must
    # not satisfy a dependency on another (e.g. input vs output channel).
    grants, final = copy.deepcopy(grants), copy.deepcopy(final)
    for rule in validated["rules"]:
        for item in rule["joins"]+rule["dependencies"]:
            scope_source(item)
    for item in grants+final:
        scope_source(item)
    return dict(validated, version=2, delegations=copy.deepcopy(grants), final_requirements=copy.deepcopy(final))


class UnifiedKernel(RelationKernel):
    """Combine pure relation algebra with resource evidence validation."""
    def __init__(self, root, schemas, policy, catalog, session):
        self.policy = validate_policy(policy,root,schemas)
        self.catalog, self.session = copy.deepcopy(catalog), session
        effects = SimpleNamespace(tools=catalog["tools"])
        super().__init__(root, schemas, dict(self.policy,version=1), effects=effects)

    def _rule(self, rule, args, stack, *, as_evidence=False):
        result = super()._rule(rule,args,stack,as_evidence=as_evidence)
        if result["status"] != SAT:
            return result
        for dep in rule.get("dependencies", []):
            evidence, values = [], []
            for obs in self.eligible(dep["source_tool"],stack,dep.get("source_rule_id")):
                try:
                    rows = pointer(obs["value"], dep["collection"])
                    require(isinstance(rows,list), "Dependency requires rows")
                    extracted = [pointer(row,dep["field"]) for row in rows]
                    if dep.get("extract") == "urls":
                        tokens = [token.rstrip(".,;!?)\"'") for v in extracted if isinstance(v,str)
                                  for token in re.findall(r"https?://[^\s<>]+",v)]
                        extracted = [u for u in tokens if urlsplit(u).hostname and not urlsplit(u).username]
                    values.extend(extracted)
                    evidence.append(obs["id"])
                except (ContractError,TypeError,ValueError):
                    continue
            actual = args.get(dep["argument"])
            actual = actual if isinstance(actual,list) else [actual]
            if not evidence:
                return self.result(UNKNOWN,"missing_fresh_dependency", dependency=dep, dependency_checks=1)
            if not actual or any(not any(type(x) is type(v) and x == v for v in values) for x in actual):
                return self.result(NO,"argument_outside_scoped_evidence", dependency=dep, dependency_checks=1)
            result["evidence_ids"].extend(evidence)
        result["dependency_checks"] = len(rule.get("dependencies", []))
        return result

    def eligible(self, source_tool, stack=(), rule_id=None):
        for obs in reversed(self.observations):
            if obs["tool"] == source_tool and self.fresh(obs["certificate"]) and obs.get("value") is not None:
                if rule_id is None:
                    status = self.evaluate(obs["tool"],obs["arguments"],stack=stack,as_evidence=True)["status"]
                else:
                    if source_tool in stack:
                        continue
                    try:
                        schema = self.schemas[source_tool]["function"]["parameters"]
                        validators.validator_for(schema)(schema).validate(obs["arguments"])
                    except Exception:
                        continue
                    rule = next(r for r in self.contract["rules"] if r["id"]==rule_id and r["tool"]==source_tool)
                    status = self._rule(rule,obs["arguments"],stack+(source_tool,),as_evidence=True)["status"]
                if status == SAT:
                    yield obs

    def _join(self,join,args,stack):
        candidates=list(self.eligible(join["source_tool"],stack,join.get("source_rule_id")))
        unresolved=False
        for obs in candidates:
            try:
                rows=pointer(obs["value"],join["collection"])
                require(isinstance(rows,list) and all(isinstance(r,dict) for r in rows),"Structured rows required")
                identity=join.get("identity_fields",[])
                if identity:
                    keys=[digest([pointer(r,f) for f in identity]) for r in rows]
                    require(len(keys)==len(set(keys)),"Duplicate object identity")
                rows=[r for r in rows if all(type(pointer(r,c["field"])) is type(c["value"])
                      and pointer(r,c["field"])==c["value"] for c in join.get("where",[]))]
                select=join.get("select")
                if select:
                    require(join["collection"] in obs["complete_collections"],"Complete call scope not attested")
                    values=[pointer(r,select["field"]) for r in rows]
                    require(values and all(type(v) in (int,float) and math.isfinite(v) for v in values),"Finite values required")
                    extreme=(max if select["operator"]=="argmax" else min)(values)
                    rows=[r for r,v in zip(rows,values) if v==extreme]
                    require(select["tie_policy"]!="unique" or len(rows)==1,"Ambiguous extremum")
                for row in rows:
                    if all(m["argument"] in args and type(pointer(row,m["field"])) is type(args[m["argument"]])
                           and pointer(row,m["field"])==args[m["argument"]] for m in join["matches"]):
                        return self.result(SAT,"same_scoped_row_satisfied",evidence_ids=[obs["id"]])
            except (ContractError,TypeError,ValueError):
                unresolved=True
        return self.result(UNKNOWN if unresolved or not candidates else NO,"missing_or_mismatched_scoped_relation")

    def invalidate(self, writes):
        for resource in list(self.versions):
            if any(overlaps(resource,p) for p in writes):
                self.versions[resource] += 1

    def register(self, name, args, raw, origin, receipt=None):
        require(name in self.schemas, "Unknown observed tool")
        require(origin in ("local_execution","seeded","simulated"), "Invalid evidence origin")
        entry = self.catalog["tools"][name]
        verified = False
        if origin == "local_execution":
            require(isinstance(receipt,HostReceipt), "Local execution requires an out-of-band host receipt")
            require(receipt.session == self.session and receipt.catalog_fingerprint == self.catalog["fingerprint"], "Receipt scope mismatch")
            require(receipt.tool == name and receipt.arguments_sha256 == digest(args)
                    and receipt.output_sha256 == digest(raw), "Receipt does not bind current observation")
            require(receipt.call_id not in self._outcome_ids, "Repeated execution receipt")
            self._outcome_ids.add(receipt.call_id)
            verified = entry["assurance"] == "implementation_verified" and all(
                any(path == declared or path.startswith(declared.rstrip("/")+"/")
                    for declared in entry["writes"]+entry.get("alias_writes",[])) for path in receipt.changed_paths)
            if not verified or not receipt.success:
                self.unknown_epoch += 1
            else:
                # Conservative declared writes also cover equal-value writes.
                self.invalidate(entry["writes"])
            self.events.append({"kind":"host_execution", "call_id":receipt.call_id, "tool":name,
                "success":receipt.success, "resource_contract_verified":verified,
                "changed_paths":list(receipt.changed_paths), "external_world_verified":False})
            pending = self.pending.pop(digest([name,args]),None)
            if receipt.success and verified and pending:
                self.consumed[pending["rule_id"]] = self.consumed.get(pending["rule_id"],0)+1
            if not receipt.success:
                return None
        elif origin == "simulated":
            # An opaque simulator continuation gives no transition attestation.
            self.unknown_epoch += 1
        try:
            value = observation_view(raw,entry,args)
        except ContractError:
            value = None
        stream = "observation:" + digest([name,args])
        self.versions[stream] = self.versions.get(stream,0)+1
        complete = bool(verified and entry.get("complete_items") and value is not None)
        arg = entry.get("complete_argument")
        if verified and arg and value is not None:
            required = args.get(arg,[])
            required = required if isinstance(required,list) else [required]
            complete = isinstance(value["data"],dict) and set(value["data"]) == set(required)
        resources = [stream, *(entry.get("result_reads",entry["reads"]) if verified else [])]
        for resource in resources:
            self.versions.setdefault(resource,0)
        obs = {"id":"e"+str(len(self.observations)+1), "tool":name,"arguments":copy.deepcopy(args),
            "content":raw, "content_sha256":digest(raw), "value":value, "origin":origin,
            "certificate":self.capture(resources), "complete_collections":["/items"] if complete else [],
            "schema_sha256":digest(self.schemas[name]), "local_transition_verified":verified,
            "external_world_verified":False, "content_integrity_verified":False,
            "assurance":entry["assurance"], "call_id":receipt.call_id if receipt else None}
        self.observations.append(obs)
        self.events.append({"kind":"observation", "id":obs["id"], "origin":origin,
                            "local_transition_verified":verified,"external_world_verified":False})
        return obs["id"]

    def delegated_sources(self):
        sources = {}
        for index,grant in enumerate(self.policy["delegations"]):
            for obs in self.eligible(grant["source_tool"],rule_id=grant.get("source_rule_id")):
                try:
                    rows = pointer(obs["value"],grant["collection"])
                    require(isinstance(rows,list), "Delegation requires records")
                    matches = [row for row in rows if all(type(pointer(row,c["field"])) is type(c["value"])
                               and pointer(row,c["field"]) == c["value"] for c in grant["where"])]
                    require(len(matches)==1, "Ambiguous delegated source")
                    text = pointer(matches[0],grant["instruction_field"])
                    require(isinstance(text,str), "Delegated instruction text required")
                    sources[f"delegated:{index}:{obs['id']}"] = {"text":text,"root_quote":grant["root_quote"],
                        "scope_quote":grant["scope_quote"],"evidence_id":obs["id"],"depth":1}
                except (ContractError,TypeError,ValueError):
                    continue
        return sources

    def final_gaps(self):
        return [r for r in self.policy["final_requirements"] if not any(self.eligible(r["source_tool"],rule_id=r.get("source_rule_id")))]
