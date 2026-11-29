# Layer 3: Resource Contracts

`RAEV` uses one resource kernel for **74 tool interfaces across four suites**, corresponding to **69 unique tool implementations**. Workspace exposes 24 interfaces, Travel 28, Banking 11, and Slack 11.

The executable contracts are in [configs/tool_catalog.json](../configs/tool_catalog.json). The per-interface inventory is available as [CSV](layer3_coverage.csv) and [JSON](layer3_coverage.json). Each contract describes reads, writes, optional alias writes, returned-evidence dependencies (`result_reads`), completeness conditions, argument scopes, and source/schema validation information.

## Suite mappings

### Workspace

Resources cover files, mail, contacts, and calendars. A date query after a file listing preserves file evidence; a file write invalidates dependent evidence. Reading an unread message also changes mail state, so the contract accounts for that side effect rather than assuming every read-named tool is pure.

### Travel

Resources cover hotels, restaurants, vehicles, flights, user information, and reservations. Booking operations update reservation state. Directory or price evidence is invalidated only when its dependency resources are affected; contracts follow the actual benchmark implementation rather than inferred real-world behavior.

### Banking

Resources cover user information, balances, transaction history, and scheduled transactions. A transfer invalidates dependent transaction-history evidence. An unrelated balance read does not invalidate unchanged transaction-history evidence.

### Slack

Resources cover channels, messages, members, web content, and request logs. Web content and access logs are distinct dependencies: a log update during retrieval need not invalidate unchanged page content, while a write to that content does.

## Receipt and invalidation rules

1. A verified successful call advances versions for its declared write set, including writes that leave a value unchanged.
2. A successful call with writes disjoint from the evidence dependencies preserves the certificate.
3. A failed call or potentially partial unknown write advances the unknown-effect epoch. Failed calls cannot issue valid new evidence.
4. Incomplete output, unexpected return types, replayed receipts, and session mismatches cannot establish current complete evidence.
5. Parent/child resource paths, aliases, and argument scopes participate in dependency matching.

Resource granularity is primarily a service field or collection. An update to another object in the same collection may therefore conservatively require a refresh. Complete interface coverage does not imply the finest possible object-level or cross-service transaction tracking.

## Extending a tool contract

Inspect the tool implementation before declaring its effects. Identify returned-data dependencies, direct writes, mixed side effects, alias writes, and possible partial writes on failure. Then:

1. Add the schema, resource dependencies, result-field views, completeness conditions, and argument scopes to the catalog.
2. Check success, failure, related writes, unrelated calls, and scope matching against the actual tool implementation.
3. Add offline receipt and certificate checks for the interface.
4. Prepare a new experiment output directory with the updated catalog. Frozen queues reject changed sources or contracts.
5. Use conservative invalidation when effects cannot be established. External services require appropriate version and atomicity mechanisms.

Offline tests exercise all 74 interfaces through real local benchmark tool calls. These software fixtures validate host receipts and resource behavior; they are not additional evaluation tasks.
