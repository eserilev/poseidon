# Poseidon

A deterministic supervisor for coding agents. It parses each shell
command, judges it against a policy table, and redacts secrets. No LLM
sits in the decision path.

Three rules:

1. Input the parser cannot type escalates. It never passes as safe.
2. A deterministic deny is final.
3. An outside judge (LLM or human) sends policy rows, not opinions.
   Tightening rows apply at once. An `AllowCall` row loosens one call,
   and only inside the safe envelope. A row that loosens standing
   policy waits for a human.

## How it works

1. **Parse** (`parse.rs`). A bash AST (tree-sitter) becomes typed facts:
   which binary runs, which paths it reads or writes, which host it
   contacts. Unknown syntax, `$(...)`, variables, and `eval` become
   `Untyped` facts.
2. **Judge** (`judge.rs`). A pure function maps the facts to `allow`,
   `ask`, or `deny`. Each refusal names a law and the fix.
3. **Rows** (`rows.rs`). A remote supervisor answers an `ask` with
   proposal rows. Tightening rows (deny a host, mark a path secret,
   taint a session) apply at once. Loosening rows (allow a host, clear
   taint) go to a human approval queue. `AllowCall` allows one call,
   and only inside the safe envelope.
4. **Redact** (`redact.rs`). Structural secret removal: PEM blocks,
   known token prefixes, high-entropy tokens. It runs before any text
   leaves the machine.
5. **Taint** (`taint.rs`). After a secret read, the session refuses all
   network paths until a human clears it.

## The laws

| Law | Verdict | Trigger |
| --- | --- | --- |
| DeniedBinaryLaw | deny | a binary on the deny list |
| DeniedHostLaw | deny | an outbound call to a denied host |
| ExfiltrationLaw | deny | a secret read plus a network or opaque path |
| TaintLaw | deny | a tainted session touches the network |
| SecretReadLaw | ask | a secret read alone |
| ResidueLaw | ask | syntax the parser cannot type |
| UnknownHostLaw | ask | an outbound host not on the allow list |
| WorkspaceLaw | ask | a write outside the workspace |

## The safe envelope

A call is inside the envelope when the session is clean and each fact is
benign or a plain outbound call. No secret read, no taint, no opaque
syntax, no outside write, nothing denied. Only there does an `AllowCall`
row take effect. The worst a wrong allow does there is fetch a page.

## Proofs

`cargo test` checks each law over its full input domain. `cargo kani`
proves the same properties:

- An extra fact never lowers a verdict.
- Untyped input never auto-allows.
- Taint closes every network path.
- A remote verdict never loosens a local one.
- No loosening row applies without a human.
- The envelope excludes every damage class.
- An allow comes out only through the envelope grant, never past a deny.

## Binaries

**`poseidon-hook`** is the gate. Add it as a Claude Code PreToolUse hook:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          { "type": "command", "command": "/path/to/poseidon-hook" }
        ]
      }
    ]
  }
}
```

**`poseidon`** is the admin CLI. Loosening happens only here:

```bash
poseidon rules list              # accepted rows, with source and reason
poseidon rules replay <id>       # what past events do without this rule
poseidon rules delete <id>
poseidon queue list              # loosening proposals that wait for you
poseidon queue replay <id>       # what past events do with it applied
poseidon queue approve <id>
poseidon queue reject <id>
poseidon compile <path>          # write the policy table and its hash
poseidon report [path]           # HTML report: verdicts, hosts, rules
poseidon check '<command>'
poseidon clear-taint <session>
```

## The backend seam

Set `POSEIDON_SEAWALL_URL` to connect a supervisor.

- Each judged call POSTs a redacted event (facts, verdict, law) to
  `<url>/events`. Raw commands and file contents never leave the
  machine.
- On an `ask`, the hook POSTs the event to `<url>/verdict` and waits up
  to 1.5 seconds for `{"verdict": ..., "rows": [...]}`. On timeout the
  ask stands and a human answers.
- The backend compiles its row database into `policy.toml` plus a
  `.sha256` and pushes both. The gate checks the hash and falls back to
  the default table on a mismatch.

Files: policy at `~/.config/poseidon/policy.toml`; rules and queue under
`~/.local/share/poseidon/` (or `POSEIDON_DATA_DIR`); events at
`~/.cache/poseidon/events.jsonl` (or `POSEIDON_EVENT_LOG`).

## Limits

- The parser types simple commands, pipelines, lists, and redirects.
  Loops, functions, and expansions escalate by design.
- Host extraction covers URLs and `user@host` forms only.
- Taint is per session, not per value.
- Only the Bash tool is judged. File tools pass through.
- The facts come from arguments. A binary can read files the parser
  does not see. Taint covers part of that gap; a sandbox tier is the
  full answer.
- The `.sha256` sidecar is an integrity check, not a signature. Real
  signing is a follow-up.
