# Kira — sanctions & PEP screening agent

Kira is an enterprise agent for [Terminal 3](https://terminal3.io) (T3N). It screens a
counterparty against the [OpenSanctions](https://www.opensanctions.org) watchlist and
returns a **clear / review / hit** verdict under a tunable risk policy, writing a
timestamped screening record that can be read back later as a compliance artifact.

Built for the T3N ADK community challenge.

---

## Why this needs a confidential compute platform

Regulated firms are required to screen counterparties before onboarding them. The
screening result on its own is not enough — when an examiner asks, the firm has to
show that the screening *happened*, when it happened, which policy was in force at
the time, and what was decided.

That makes the audit record the product, not a debug log. Kira writes each screening
into a tenant KV map inside the TEE, keyed by the caller's own case reference:

```json
{
  "screened_at_ms": 1788019254390,
  "screening_ref": "REF-007",
  "query_name": "Alexander Konstantinovich Zakharov",
  "schema": "Person",
  "verdict": "review",
  "reason": "strong match on a politically exposed person, not a sanctions listing - enhanced due diligence, not a block",
  "top_score": 1,
  "matched_id": "Q140121959",
  "policy_version": "1.0.0",
  "dataset": "default",
  "candidates": [
    { "id": "Q140121959", "caption": "Alexander Konstantinovich Zakharov", "score": 1, "topics": ["role.pep", "role.diplo"] }
  ]
}
```

The OpenSanctions API key never leaves the enclave. It is sealed into
`z:<tid>:kira-secrets` via the control plane and read by the contract at call time —
the agent invoking Kira cannot retrieve it, and neither can the developer who
seeded it.

T3N's own audit surface records *that* `screen-entity` was invoked. Kira records
*what it concluded*. The two are complementary, which is why screening records live
in a tenant map rather than being pushed at the host `audit` interface (which is
read-only — a single `query` function, no write).

---

## The part that isn't a name lookup

A sanctions match above the confidence threshold is a **prohibition**. A politically
exposed person is **not** — being a PEP triggers enhanced due diligence, which means
a human looks at it, not that the counterparty is blocked.

Getting that distinction wrong in either direction is expensive. Treat every PEP as a
hit and you bury your compliance team in false positives. Treat a sanctioned party as
a review item and you have a regulatory problem.

Kira encodes the asymmetry directly. From a live run:

```text
VERDICT: REVIEW
reason:  strong match 1.000 on a politically exposed person, not a sanctions
         listing - enhanced due diligence, not a block
score:   1.000
candidates:
  1.000  Alexander Konstantinovich Zakharov  [role.pep, role.diplo]  Q140121959
```

A perfect 1.000 match — as certain as the API gets — and the verdict is still
`review`, because the entity carries `role.pep` and `role.diplo` but no sanctions
topic. A naive screener returns `hit` here and creates work for an analyst who has to
unpick it.

The other half of the problem is that names are ambiguous. They transliterate
inconsistently, reorder, and abbreviate. A single query returns candidates across
scripts and spellings:

```text
VERDICT: HIT
reason:  sanctions listing matched at 0.920
candidates:
  0.920  Alexander Vyacheslavovich ZAKHAROV  [debarment, sanction, corp.disqual]
  0.900  Zakharov Oleksandr (Cyrillic)       [sanction]
  0.864  Zakharov, Alexander Yurievich (Cyr) [role.pol, role.pep]
  0.864  Alexander Konstantinovich Zakharov  [role.pep, role.diplo]
  0.814  Alexandra Zakharova                 [sanction.linked]
```

Which is why there are three verdicts rather than two. The middle band exists so
genuinely uncertain matches reach a person instead of being silently resolved.

---

## Risk policy is configuration, not code

The thresholds and topic sets live in `z:<tid>:kira-policy`, not in the contract:

```json
{
  "policy_version": "1.0.0",
  "dataset": "default",
  "hit_threshold": 0.85,
  "review_threshold": 0.60,
  "sanction_topics": ["sanction", "sanction.linked"],
  "pep_topics": ["role.pep", "role.rca"],
  "cap_pep_at_review": true
}
```

A compliance officer who wants a more conservative review band moves
`review_threshold` to `0.50` by writing to the map. No rebuild, no re-registration,
no redeploy. The `policy_version` is stamped into every screening record, so an
auditor can tell which rules were in force for any given decision.

If the map is empty the contract falls back to a built-in default and logs that it
did so. An invalid policy — thresholds out of range, or a review threshold above the
hit threshold — is rejected outright rather than silently clamped.

---

## Layout

```text
z-kira/                  Rust -> wasm32-wasip2 TEE contract
  src/lib.rs             wit-bindgen entry point, dispatches the two exports
  src/policy.rs          verdict logic + 11 native tests. No host calls.
  src/screen.rs          screen-entity: key, policy, OpenSanctions, decide
  src/audit.rs           screening record write + get-screening read
  wit/world.wit          exported interface + host imports
  wit/deps/              vendored host ABI packages
  Cargo.toml

kira-app/                Node/TypeScript operator scripts
  setup.ts               register + maps + ACLs + secret + policy + egress
  invoke.ts              run a screening
  getrecord.ts           read a screening record back
  regrant.ts             standalone ACL re-grant (setup.ts does this too)
```

`policy.rs` deliberately makes no host calls, so the entire decision layer runs
under `cargo test` with no network, no API key, and no T3N connection:

```text
$ cargo test
running 15 tests
test policy::tests::pep_high_score_is_capped_at_review ... ok
test policy::tests::sanctioned_pep_is_still_a_hit ... ok
test policy::tests::inverted_thresholds_are_rejected ... ok
...
test result: ok. 15 passed; 0 failed
```

A maintainer can verify the risk logic in about thirty seconds.

---

## Running it

**Prerequisites:** Rust with the `wasm32-wasip2` target, Node 20+, a T3N API key with
test credits, and an [OpenSanctions API key](https://www.opensanctions.org/api/).

```bash
export T3N_API_KEY="..."
export OPENSANCTIONS_API_KEY="..."
```

Build:

```bash
cd z-kira
cargo test
cargo build --release --target wasm32-wasip2
```

Deploy — one command, idempotent, safe to re-run:

```bash
cd ../kira-app
npm install
npx tsx setup.ts
```

`setup.ts` registers the contract, creates the three maps if absent, re-grants their
ACLs to the current contract id, seals the API key, seeds the policy, and authorizes
egress to `api.opensanctions.org`.

The ACL re-grant matters. Re-registering a tail allocates a **new** contract id, which
orphans map ACLs scoped to the previous one — the contract then fails to read its own
secret, with an error that points at the secret rather than at the ACL. Re-granting
unconditionally on every run removes the trap, so redeploying is a version bump and
one command.

Screen a counterparty:

```bash
npx tsx invoke.ts REF-001 "Aleksandr Zacharov" Person
npx tsx invoke.ts REF-002 "Nordic Trading Group" Company
npx tsx getrecord.ts REF-001
```

Arguments are `screening_ref`, `name`, then optional `schema`, `birth_date` and
`country`. Schema is one of `Person`, `Company`, `Organization`, `LegalEntity`.

---

## Contract interface

`screen-entity` takes:

```json
{ "screening_ref": "REF-001", "name": "Jane Doe", "schema": "Person",
  "birth_date": "1965", "country": "ru" }
```

and returns:

```json
{ "screened_at_ms": 1788019254390, "screening_ref": "REF-001",
  "query_name": "Jane Doe", "schema": "Person", "verdict": "clear",
  "reason": "...", "top_score": 0.0, "matched_id": null,
  "policy_version": "1.0.0", "dataset": "default", "candidates": [] }
```

`get-screening` takes `{ "screening_ref": "REF-001" }` and returns the stored record.

---

## Maintenance

One external dependency (OpenSanctions), one host cluster, no model and no prompt.
Nothing here drifts on its own: the watchlist data changes, but that is the data
vendor's job, and the response shape Kira parses is a documented API contract.

Routine changes and where they go:

| Change | Where | Rebuild? |
|---|---|---|
| Retune thresholds | `kira-policy` map | No |
| Add or remove risk topics | `kira-policy` map | No |
| Switch dataset scope | `kira-policy` map | No |
| Change verdict logic | `policy.rs` + tests | Yes |
| Add a query field | `screen.rs` | Yes |

**Post-challenge:** I intend to keep running Kira rather than hand it over.

---

## Known limitations

- **No continuous re-screening.** Kira screens on demand. Watchlists change, so a
  counterparty that was clear at onboarding can be designated later. The `kv-store`
  interface exposes a lexicographic `scan`, which would let a scheduled job walk
  stored records and re-screen them without an external index — the natural next
  feature.
- **Records are not signed.** The host `signing` interface exists in the vendored WIT
  at 2.1.0 (the docs list it as coming soon), so a tamper-evident signed record looks
  achievable. Unsigned records sit in a tenant-owned map, which the tenant can
  overwrite.
- **No dataset scoping.** OpenSanctions supports narrowing the source list with
  `include_dataset` and `exclude_dataset` to cut false positives. Kira queries the
  default collection. Worth exposing through the policy map.
- **One query per call.** The match endpoint accepts batches; Kira sends one.
  Batching would cut cost and latency for bulk onboarding.

---

## Bugs and docs gaps found while building

Filed in full in the submission document. In brief:

1. **SDK 5.3.0 rejects the testnet trust manifest as malformed.** The same endpoint
   returns valid signed JSON via curl. Pinning to 5.2.0 resolves it. The error names
   no field, so there is no way to tell what failed validation without reading SDK
   source.
2. **POST bodies arrive double-encoded when the content type header is set
   explicitly** on an outbound call from a contract. The upstream API received the
   body as a JSON string rather than an object. Removing the header fixes it. This is
   a silent corruption bug for any contract making a POST.
3. **Map create and update take different argument shapes.** `create` takes a single
   object containing the tail; `update` takes the tail as a positional argument
   followed by a patch object. The validation error reports a tail regex failure
   rather than naming the undefined field, which sends you looking in the wrong place.
4. **No documented contract-side KV write.** The reference table lists `kv-store` and
   the walkthrough shows `get`, but the write function `put` appears only in the
   vendored WIT.

---

## Licence

MIT.
