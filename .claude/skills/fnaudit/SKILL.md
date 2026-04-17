---
name: fnaudit
description: Consult or update per-function security audit notes for C/C++ code. Use when reviewing C or C++ for security issues, when the user asks "what do we know about <symbol>", when asked to audit/annotate a function, or any time a `fnaudit` database (`*.db` with a `FNAUDIT_DB` env var set, or mentioned in the conversation) is present. Knowledge covers function intent, implementation issues, global-state effects, pre/postconditions, and which commit the review was done against.
---

# fnaudit

A CLI for a SQLite-backed database of per-function security audit notes over C/C++ codebases (sized for Chrome/Firefox). Entries are keyed by fully-qualified symbol + signature + file:line, which disambiguates C++ overloads and anonymous-namespace collisions.

## When to use this skill

- **Before** reviewing a C/C++ function for security issues: look it up — someone (possibly a past you) may already have notes, and re-deriving them wastes effort.
- **After** deriving non-obvious behavior: record it so future reviewers don't redo the work.
- **When staleness matters**: if the audited commit no longer matches the current tree, trust the audit less or re-review.

If the repository has no `fnaudit` database and the user hasn't asked for audits, do not invoke this skill — it is not a general note-taking tool.

## Finding the database

The CLI reads `--db <path>` or the `FNAUDIT_DB` environment variable. If neither is set, ask the user — **do not guess a path**. If a `.fnauditrc` or similar is ever added later, check for it first.

```bash
export FNAUDIT_DB=/path/to/codebase/audits.db
```

All commands below assume `FNAUDIT_DB` is set. If you'd rather pass it explicitly, use `fnaudit --db <path> <cmd>`.

## Looking things up

### Single symbol

```bash
fnaudit get "net::HttpStreamFactory::ProcessAlternativeServices"
```

Always returns a **JSON array** — empty on miss, one or more entries on hit (multiple entries = C++ overloads or redefinitions across files). Parse the result; do not grep it.

Narrow overloads:

```bash
fnaudit get "crypto::RSA::VerifyPKCS1" --signature "bool(base::span<const uint8_t>, base::span<const uint8_t>, HashAlgorithm)"
fnaudit get "crypto::RSA::VerifyPKCS1" --file crypto/rsa.cc
```

### Many symbols at once — IMPORTANT

Each CLI invocation pays ~70ms of Python startup. If you have more than a handful of symbols to look up, **batch them** — one invocation handles any number of queries:

```bash
printf 'net::HttpStreamFactory::ProcessAlternativeServices\nbase::strings::CopyToBuffer\ncrypto::RSA::VerifyPKCS1\n' \
  | fnaudit get --batch
```

Output is JSONL, one line per input symbol: `{"symbol": "...", "matches": [...]}`. An empty `matches` array means no audit exists yet.

Rule of thumb: if you're about to review 10+ functions, collect the symbols first, do one batched lookup, then proceed.

### Full-text search

When you don't know the symbol but know what you're looking for ("has anyone flagged timing leaks?", "find all buffer overflow issues"):

```bash
fnaudit search "timing oracle"
fnaudit search "buffer-overflow"
fnaudit search "SHA-1"
```

FTS5 syntax applies: `"exact phrase"`, `term*` for prefix, `a OR b`, `a AND b`. Indexed fields are the qualified symbol, intent, issues, and pre/postconditions.

### Filtered lists

```bash
fnaudit list --class HttpStreamFactory
fnaudit list --namespace net
fnaudit list --file-prefix crypto/
```

## Adding entries

### Entry schema

Required fields: `symbol_qualified`, `signature`, `file_path`, `line_start`.
Strongly recommended: `intent`, `issues` (array of `{severity, category, description}`), `reviewer`, `source_commit`.
Helpful when relevant: `namespace`, `class_name`, `line_end`, `global_state` (`{reads: [...], writes: [...]}`), `preconditions`, `postconditions`, `callers_sample`, `symbol_mangled`.

Minimal example (one JSON object):

```json
{
  "symbol_qualified": "net::HttpStreamFactory::ProcessAlternativeServices",
  "class_name": "HttpStreamFactory",
  "namespace": "net",
  "signature": "void(HttpNetworkSession*, const base::Value::List&, const url::SchemeHostPort&, const NetworkAnonymizationKey&)",
  "file_path": "net/http/http_stream_factory.cc",
  "line_start": 432,
  "line_end": 510,
  "intent": "Parse Alt-Svc header payload and register alternative services for the given origin.",
  "issues": [
    {"severity": "medium", "category": "input-validation",
     "description": "Does not reject entries whose advertised port is below 1024 when origin is non-privileged."}
  ],
  "global_state": {"reads": ["features::kHttp3"], "writes": ["HttpServerProperties::SetAlternativeServices"]},
  "reviewer": "claude-opus-4-7",
  "source_commit": "abc1234def"
}
```

### Single entry

```bash
echo "$json" | fnaudit add
# or
fnaudit add --file /tmp/entry.json
```

Returns `{"action": "inserted|updated|unchanged", "content_hash": "..."}`. The `content_hash` covers the audit content; `reviewed_at` only bumps when the hash changes. Re-submitting an identical entry is a no-op.

### Many entries

```bash
cat entries.jsonl | fnaudit bulk-add
```

Runs in a single transaction. Use this whenever you have more than ~3 entries to add.

### `source_commit` is important

Always set `source_commit` to the git SHA the code was at when you reviewed it (`git rev-parse HEAD`). This is what lets `fnaudit stale --commit <ref>` tell future reviewers what's out of date.

### `issues` schema conventions

- **severity**: `critical`, `high`, `medium`, `low`, `info`
- **category**: short kebab-case tag — `buffer-overflow`, `input-validation`, `tocttou`, `integer-overflow`, `crypto`, `logic`, `auth`, `injection`, `uninitialized`, `use-after-free`, `deserialization`, etc. Prefer reusing categories already present in the DB (`fnaudit list` or `fnaudit search <category>` to see what's there).
- **description**: one to three sentences. State the concrete risk, not just the symptom.

## Version control

**JSONL is the source of truth, the `.db` is a build artifact.**

- `fnaudit export-jsonl <dir>` writes one `.jsonl` file per source file, mirroring the source tree. Commit these.
- `fnaudit build <dir>` rebuilds the DB from the tree. Clears existing rows.
- `fnaudit check <dir>` verifies DB and tree match; exits nonzero on drift. Good for CI.

A typical workflow after adding entries:

```bash
fnaudit export-jsonl audits/
git add audits/ && git diff --cached | head -40   # sanity-check the diff
```

If you see spurious diffs on entries you didn't touch, something is wrong — probably a normalization bug; investigate rather than committing.

## Staleness

```bash
fnaudit stale --commit $(git rev-parse HEAD) --keys-only
```

Returns entries whose `source_commit` is missing or doesn't match. Two things to do with the result:

1. For functions **the user is about to review**, treat stale audits as hints rather than truth. Re-read the code, and update the audit.
2. For functions **not in the current review scope**, leave them — marking as stale is free; re-auditing isn't.

## Efficiency guidance

- One batched `fnaudit get --batch` beats 100 single invocations. Collect symbols first.
- For adds, `bulk-add` over a JSONL temp file beats many `add` calls.
- `fnaudit search` is FTS5 — very fast even on millions of rows. Prefer it over shell-piping through `list`.
- Do not open the `.db` with `sqlite3` directly to bypass the CLI. The content-hash/reviewed-at invariants are maintained by the tool, not the schema.

## What NOT to put in an audit entry

- **Call-graph data.** Use the user's existing call-graph tool.
- **Code snippets longer than ~5 lines.** Link via `file_path:line_start` instead; snippets rot.
- **Findings from a single speculative grep.** Audit entries are reviewed claims, not leads.
- **Opinions on code style** unrelated to security or correctness.

## Troubleshooting

- `error: database not found` — `FNAUDIT_DB` points at a nonexistent file, or the user hasn't run `fnaudit init` yet. Ask before creating a new DB.
- `fnaudit check` exits nonzero — the DB and JSONL have drifted. Either someone edited the JSONL without `fnaudit build`, or edited the DB without `fnaudit export-jsonl`. Resolve by re-building or re-exporting, after understanding which side is authoritative for the change.
- FTS query errors on special characters — wrap terms in double quotes, e.g. `fnaudit search '"use-after-free"'`.
