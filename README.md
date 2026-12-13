# unit-system — a system on a unit

Not an agent, not a package, not a framework. The **whole system is one file**: `unit.py`. Python standard library
only, no install step, no dependencies. Copy that file anywhere and you have copied the entire system — kernel, memory,
connectors, bus, signed snapshots, self-test, demo and CLI. The unit can even copy itself (`clone`) and prove the
copy is byte-identical.

Sibling of System on an Agent, Door (radio wave), wifi-system, ai-system, emulator-system and crypto-system.

## The concept

A system on a chip puts a CPU, memory, I/O and a bus on one piece of silicon. System on an Agent puts a planner,
memory + skills, connectors and a bus/router into one agent. **A system on a unit puts the same four parts into one unit
of code.**

| System on a Chip | System on an Agent | System on a Unit (`unit.py`) |
|---|---|---|
| CPU | Planner | **Kernel** — parses a line, chains steps with `then`, runs verbs and skills (`Unit.step/exec/run`) |
| Memory | Memory + skills | **Store** — key-value memory and named skills in a hash-chained, append-only journal |
| I/O | Connectors | **Connectors** — echo, a sandboxed file connector, a clock |
| On-chip bus | Bus / router | **Bus** — routes verbs to handlers, fires add-on hooks (`before_step`, `after_step`, `on_error`) |

What the unit adds, because it is one self-contained thing: **it knows which file it is.** `hash` returns the sha256 of
`unit.py` itself, every signed snapshot records that hash, and `clone` writes a byte-identical copy.

## Quickstart

```bash
python unit.py selftest                 # 18 built-in checks: RFC test vectors, store, snapshots, tamper, stdlib-only
python unit.py demo                     # 59 numbered checks, end to end
python unit.py --home mine set greeting hello world
python unit.py --home mine get greeting
python unit.py --home mine "incr visits then incr visits 41 then get visits"
python unit.py --home mine "skill def bump = incr $1 $2; get $1"
python unit.py --home mine skill run bump hits 5
python unit.py --home mine calc "2*(3+4)**2"
python unit.py --home mine snapshot s.json              # signed (ed25519 by default; "hmac" also available)
python unit.py --home mine verify s.json
python unit.py --home other restore s.json pubkey=$(python unit.py --home mine pubkey)
python unit.py --home mine clone /elsewhere/unit.py     # the whole system, copied
python unit.py shell < commands.txt                     # one command line per line
```

The home directory is `--home DIR`, else `$UNIT_HOME`, else `./.unit`. It holds `journal.jsonl` (state), `unit.key` (mode 0600; never printed)
and `files/` (the file connector's sandbox). Python 3.10+.

As a library: `import unit; u = unit.Unit('home'); u.run('set a 1')` (`run` raises `UnitError`; `exec` returns results).

## Commands

| verb | what |
|---|---|
| `PING`, `ECHO [text]`, `HELP`, `STATUS` | liveness, echo connector, usage, state summary (version, source hash, journal head, signer id) |
| `SET key value`, `GET key`, `DEL key`, `INCR key [n]`, `LIST [prefix]` | memory. Keys `[A-Za-z0-9_.:/-]{1,64}`, values ≤ 1024 printable chars, ≤ 1024 keys |
| `SKILL LIST | SHOW n | DEF n = step; step | DEL n | RUN n args` | reusable procedures, ≤ 16 steps, `$1..$9` / `$*` arguments, nesting ≤ 4 deep. Snapshot/restore/clone and skill def/del are refused inside skills |
| `CALC expr` | safe calculator (AST whitelist, no `eval`): `+ - * / // % **`, `abs min max round`, power size capped |
| `READ file`, `WRITE file [text]`, `FILES` | file connector confined to `<home>/files` (no `..`, absolute paths or symlink escapes; ≤ 64 KB). Files are **not** part of signed state |
| `CLOCK` | UTC time (injectable clock for deterministic runs) |
| `HASH`, `CHAIN`, `LOG [n]`, `PUBKEY` | source sha256, verify the journal chain, recent entries, Ed25519 public key |
| `SNAPSHOT path [ed25519|hmac]`, `VERIFY path [pubkey=HEX] [unpinned]`, `RESTORE path [pubkey=HEX] [force]` | signed snapshots |
| `CLONE path` | write this very file to `path` (refuses to overwrite), verify it is byte-identical |

Chain steps with ` then ` (stops at the first error). CLI meta commands: `selftest`, `demo`, `shell`, `version`.

## Architecture

```
 python unit.py <line>  /  Unit.run(line)
        │ split on " then "
        ▼
 Kernel.step ──► parse (verb table: arity, last arg takes the rest) ──► Bus.fire(before_step)
        │                                                                   │
        ▼                                                                   ▼
   verb handler ──► Store (memory + skills) ──► journal.jsonl     add-on hooks (errors in add-ons are swallowed)
        │            entry_n = {seq, op, args, hash=sha256(prev ‖ canonical(entry))}
        ├──► Connectors: echo · files/ sandbox · clock
        └──► Snapshot: {format, scheme, signer, sig, body{unit{version,sha256}, journal[], head, state_digest}}
                      sig = Ed25519 or HMAC-SHA256 over "unit-snapshot/1\n" ‖ canonical(body)
```

* **State is the journal.** Memory and skills are derived by replaying `journal.jsonl`; every open re-verifies the hash chain and
  re-validates every entry, so a tampered or truncated journal refuses to open, and a re-chained but invalid entry is still refused.
* **Stale writers cannot fork the chain.** Before each append the unit checks that the file is the size it last wrote.
* **Snapshots** carry the whole journal, the head hash, a state digest and the sha256 of the unit build that wrote them.
  Verification checks the signature (pinned to a trusted key), the chain, and that the replayed state matches the signed digests.
  A different unit refuses your snapshot unless you pin its key (`pubkey=HEX`, Ed25519 only). `unpinned` checks the signature
  alone and proves nothing about *who* signed.

## Signing without `cryptography`: the tradeoff

The earlier builds used the `cryptography` package for Ed25519. A one-file, zero-dependency unit can't, so it carries two stdlib options:

| | Ed25519 (default) | HMAC-SHA256 |
|---|---|---|
| implementation | ~100 lines of pure Python (RFC 8032), checked against RFC 8032 test vectors | `hmac` + `hashlib` from the stdlib |
| who can verify | anyone holding the public key (`PUBKEY`) — can pin it on another unit | only holders of the secret key, who could also forge |
| speed | a few ms per sign/verify | microseconds |
| side channels | **not constant-time**, not audited. Fine for local files; don't use on a shared host with hostile co-tenants | constant-time compare via `hmac.compare_digest` |
| key location | `<home>/unit.key` (mode 0600) | same file; to restore an HMAC snapshot elsewhere you must copy that key file |

Rule of thumb: Ed25519 when the snapshot leaves the machine, HMAC when you only need local tamper-evidence.

## Limits (honest)

* One writer at a time per home: concurrent processes are detected (the second gets an error), not merged. No file locking.
* Pure-Python Ed25519 is unaudited and not constant-time. Do not use this to guard anything of value.
* Keys sit unencrypted in `unit.key` (0600). No passphrase, no rotation.
* The file connector's contents and the clock are outside the signed state; snapshots cover memory and skills only.
* Memory is small by design (1024 keys, 1024-char values); the whole journal is loaded and replayed on every open.
* `clone` proves the copy equals the running file, not that the running file is trustworthy; compare `hash` against a hash you got elsewhere.
* A snapshot from a different build still restores (the journal format is what is verified); `build=different` is reported.

## Tests

```bash
python -m pytest -q            # 179 tests (pytest is only for the tests; unit.py does not import it)
python -I unit.py selftest     # 18/18
python -I unit.py demo         # 59/59
```

The tests also assert that `unit.py` imports only standard-library modules, runs under `python -I` from another directory,
and that a cloned copy passes its own selftest.

## License

MIT. Copyright (c) 2026 Joshua Almeida.
