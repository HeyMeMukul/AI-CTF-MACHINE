<p align="center">
  <img src="assets/banner.png" alt="AI-CTF-MACHINE — a jeopardy CTF run as a leased job queue with an oracle gate" width="100%">
</p>

<h1 align="center">AI-CTF-MACHINE</h1>

<p align="center">
  <b>A jeopardy CTF run as a job queue, not a chatbot.</b><br>
  Leased challenges, one container per attempt, a submit ledger and an oracle that decides — in Python with tests.
</p>

<p align="center">
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/license-MIT-F43F5E.svg"></a>
  <a href="engine/"><img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-3776AB.svg"></a>
  <a href="https://github.com/HeyMeMukul/AI-CTF-MACHINE/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/HeyMeMukul/AI-CTF-MACHINE?color=F43F5E"></a>
  <a href="https://github.com/HeyMeMukul/AI-CTF-MACHINE/issues"><img alt="Issues" src="https://img.shields.io/github/issues/HeyMeMukul/AI-CTF-MACHINE"></a>
</p>

<p align="center">
  <a href="#-what-it-does">What it does</a> ·
  <a href="#-quickstart">Quickstart</a> ·
  <a href="#-how-it-works">How it works</a> ·
  <a href="#-two-front-ends">Two front ends</a> ·
  <a href="#-measured">Measured</a> ·
  <a href="#-limits">Limits</a>
</p>

---

The failure modes I designed against are operational, not intellectual: resubmitting a value the
platform already rejected, printing a flag into a transcript, burning an hour on one challenge while
cheaper points decayed in the ranking. Most of this repository is therefore bookkeeping. The prompts
are four markdown files; the queue, the ledger and the oracle are Python with tests.

It is built for the two ways a CTF actually gets played: a **daemon** that grinds easy and medium
challenges overnight, and a **copilot** where an agent plans and a human gates the browser.

> **The gate.** A challenge is `solved` only when the oracle says so. A markdown file, a model's
> confidence or a plausible-looking string cannot mark a task solved — and an accepted flag is
> written to disk `0600`, never into the trace.

## ✨ What it does

| Stage | Where | What happens |
|---|---|---|
| Sync | `engine/adapters/ctfd.py` | Lists unsolved challenges, fetches detail + files, enqueues them |
| Lease | `engine/scheduler.py` | Ranks queued rows by expected value and leases one per worker |
| Isolate | `engine/envs.py` | One container per task: `--cap-drop ALL`, `no-new-privileges`, 2 CPU, 2 GB, 256 PIDs |
| Solve | `engine/solver.py` | One tool call per turn — `bash`, files, `http`, `catalog_search`, `submit_flag`, `finish` |
| Gate | `engine/tools.py` | Every submit goes through a shared `SubmitLedger` before it reaches the oracle |
| Decide | `engine/core.py` | `accepted` / `rejected` / `unknown` from the platform API or a salted SHA-256 |
| Record | `engine/daemon.py` | `outcomes` row, `trace.jsonl`, result JSON, `flags/<task>.txt` at `0600` |

Nine tools in the loop, two platform adapters (CTFd, local), and a knowledge tier that only loads
recipes marked `verified: true` or `verification: source`.

## ⚡ Quickstart

### Offline — no API key, no Docker, no network

Needs `python3` (3.10+) and nothing else. The engine is stdlib-only by design.

```bash
git clone https://github.com/HeyMeMukul/AI-CTF-MACHINE.git
cd AI-CTF-MACHINE
python3 -m engine selftest        # 21 tests, then 4/4 fixtures
```

Run the queue end to end against the bundled fixtures, then inspect it:

```bash
python3 -m engine daemon --platform local --tasks-dir eval/tasks \
    --provider mock --sandbox local --workers 4 --once

python3 -m engine status          # states, outcomes, per-task rows
```

Expected: `[sync] 4 new task(s)`, four `[solved]` lines, `[done] {... 'solved': 4}`.

### Live — needs a CTFd token, an LLM key and Docker

```bash
./scripts/build_image.sh          # builds ctf-kali:latest; doctor fails until it exists

export CTFD_URL="https://your-ctf.example"
export CTFD_TOKEN="ctfd_..."      # CTFd: profile -> Settings -> Access Tokens
export LLM_BASE_URL="https://api.openai.com/v1"
export LLM_API_KEY="..."
export LLM_MODEL="..."

python3 -m engine doctor --ping   # provider, sandbox image, recipes, catalog, CTFd
./run_auto.sh                     # WORKERS=8 MAX_HOURS=12 EVENT_SLUG=ctf ATTEMPTS=1
```

`run_auto.sh` refuses to start if the image is missing or `doctor` fails, then execs
`python3 -m engine daemon --platform ctfd --provider openai` with those env vars mapped onto its flags.

Watch it while it runs:

```bash
python3 -m engine status --db events/ctf/state.sqlite3
tail -f events/ctf/runs/*/attempt-1/trace.jsonl
```

`--once` does a single pass; `--attempts N` gives a failed task N fresh trajectories and passes
forward one line per failed attempt instead of the dead transcript.

## 🧠 How it works

```mermaid
flowchart TD
  A["Sync: CTFd list + files"] --> B["Enqueue in SQLite"]
  B --> C{"Lease: rank rows by EV"}
  C --> D["Container per task"]
  D --> E["Tool loop: one call per turn"]
  E --> F{"Ledger: unseen value, budget left?"}
  F -->|"repeat or 5/5"| E
  F -->|"new candidate"| G["Oracle: platform attempt"]
  G -->|accepted| H["Solved: flag file 0600"]
  G -->|rejected| E
  H --> C
```

One process, one SQLite file, one thread pool. `scheduler.py` owns the queue, `daemon.py` the pool,
`solver.py` the turn loop, `tools.py` the submit gate, `adapters/ctfd.py` the oracle. Expired leases
go back to `queued` via `requeue_expired()`, or to `blocked` at `max_attempts` (3), so a killed worker
does not lose a task.

I keep those stages separate because each one is a way an agent loses points in a live event: a queue
that forgets, a sandbox that leaks, a ledger that double-spends the platform's submission budget, an
oracle whose refusal is read as "try again".

### What a lease is worth

`Store.lease()` sorts queued rows on `Store._ev()`:

```python
def _ev(self, row: sqlite3.Row, now: float) -> float:
    task = Task.from_dict(json.loads(row["payload"]))
    p = self.p_solve(row["category"], row["difficulty"])
    points = max(int(row["points"] or 0), 1)
    age_h = max(0.0, (now - float(row["created_at"])) / 3600.0)
    decay = max(0.35, 1.0 - age_h / 24.0)
    attempts = int(row["attempts"] or 0)
    cost = 1.0 + 0.5 * attempts
    return (p * points * decay) / cost
```

`p_solve` blends a difficulty prior — 0.55 easy, 0.35 medium, 0.15 hard, 0.05 insane — with observed
`outcomes` for that category and difficulty, using four pseudo-counts. Decay starts at 1.0 and loses
1/24 per hour, floored at 0.35. Each recorded attempt adds 0.5 to the denominator, so a task on its
fifth attempt must be worth three times as much to rank where it did on its first.

The claim is guarded by `UPDATE ... WHERE id=? AND state='queued'`, so two threads cannot lease the
same row.

### The ledger

`SubmitLedger` is created once per task in `Daemon._run_task` and passed into every attempt:
`max_submits=5`, a `tried` set that refuses an exact repeat, and a trace record carrying the SHA-256
and length instead of the value. Retries cannot exceed the platform's submission budget, and a
rejection means *change the hypothesis*, not *try again*. `tools/flag_checker.py` only checks answer
syntax; it never decides a verdict.

## 🪟 Two front ends

Same tree, same rules, different owner of the loop.

| | `run_auto.sh` | `start.sh` + `opencode` |
|---|---|---|
| Loop owner | `engine daemon` thread pool | Lead agent plans, worker executes |
| Queue | `events/<slug>/state.sqlite3` | `state.json` + `challenges/_index.json` |
| Execution | one `ctf-kali` container per task | your host, plus Chrome on CDP `:9222` |
| Submit | `submit_flag` tool, shared ledger | `tools/submit.py`, after you approve |
| Good at | many easy and medium challenges overnight | browser-gated challenges, CAPTCHA, hints |

The copilot path is `./start.sh "Event Name" https://ctf.example`, then `opencode`. `opencode.json`
defines two agents: `build` (lead) has `bash` denied, `general` (worker) runs the commands, with 26
slash commands on top — `/triage`, `/resume`, `/solve`, `/validate`, `/submit`, `/writeup`, plus one
per domain. The operator protocol has six phases, `TRIAGE` through `WRITEUP`, in
[`phases/PHASE_ARCHITECTURE.md`](phases/PHASE_ARCHITECTURE.md).

`tools/submit.py` is the sanctioned gate: Playwright over CDP, `--pace 10` by default, exit 0 solved,
1 rejected or unclear, 2 blocked by a challenge page, 3 over budget or a repeat of a value already
refused.

## 📊 Measured

Run on a fresh clone, offline, on Python 3.12:

| Measure | Value | Reproduce with |
|---|---|---|
| Test functions | 21, all passing in about 2 s | `python3 -m unittest discover -s tests -v` |
| Offline fixtures | 4/4 solved, pass@1 1.00 | `python3 -m engine selftest` |
| Daemon demo | 4/4 solved, `outcomes=4` | the `daemon --once` command above |
| Eval tasks | 4 — `base64`, `caesar`, `strings`, `xor` | `ls -d eval/tasks/*/ \| wc -l` |
| Platform adapters | 2 — CTFd, local | `ls engine/adapters/*.py \| grep -v __init__ \| wc -l` |
| Tools in the solver loop | 9 | `grep -c 'if name == "' engine/tools.py` |
| Skill cards | 51 — 19 core, 32 imported | `find skills -name SKILL.md \| wc -l` |
| Verified recipes | 36 — 4 fixture-tested, 32 source-verified | `ls recipes/*.json \| wc -l` |
| Catalog entries | 2,015 | `knowledge/catalog/index.json` |
| Slash commands | 26 | `python3 -c "import json;print(len(json.load(open('opencode.json'))['command']))"` |

None of that is a solve-rate claim. The fixtures are plumbing tests with scripted mock providers;
[`docs/SCORECARD.md`](docs/SCORECARD.md) keeps the measured score at 0/10 until a real benchmark runs.

## 📚 Docs

| Doc | What is inside |
|---|---|
| [`engine/README.md`](engine/README.md) | Config keys, knowledge tiers, provider layer, architecture |
| [`docs/AUTONOMOUS.md`](docs/AUTONOMOUS.md) | The shortest path from CTFd URL + key to a running daemon |
| [`docs/EVIDENCE.md`](docs/EVIDENCE.md) | What the offline checks prove, and what they do not |
| [`docs/HARDENING.md`](docs/HARDENING.md) | Retry, escalation and decontamination on hard challenges |
| [`docs/LIVE_OPS.md`](docs/LIVE_OPS.md) | Live-operation doctrine — every rule cost a burned submit |
| [`docs/SKILL_IMPORTS.md`](docs/SKILL_IMPORTS.md) | The imported skill catalog and its licences |
| [`docs/SCORECARD.md`](docs/SCORECARD.md) | Machinery vs measured vs live, with the evidence gate |
| [`docs/FRAMEWORK_REVIEW.md`](docs/FRAMEWORK_REVIEW.md) | What v1 got wrong and what v2 changed |

## ⚠️ Limits

- **It runs as root in the container.** `DockerEnv.start()` passes `--cap-drop ALL`,
  `--security-opt no-new-privileges`, `--pids-limit 256`, `--memory 2g`, `--cpus 2` and a 256 MB
  `--tmpfs /tmp`, but no `--user`. Anything `bash` writes under `/work` is root-owned on the host.
- **No `state.json` ships.** The interactive path stops at step `[2]` until you supply one; the
  daemon never opens it. `tools/bench.py` and `tools/framework_lint.py --strict` also expect it, so
  they fail on a fresh clone.
- **The browser pipeline is an untested scaffold.** `tools/browser_extract.py` labels itself
  `UNTESTED scaffold (M0)`, and `tools/submit.py` reads the verdict out of page text under the same
  layout assumption.
- **Redaction is one regex.** `FLAG_RE` covers `picoctf`, `htb`, `thm`, `flag` and `ctf` prefixes; a
  flag with any other prefix can still reach a trace line.
- **Live tasks get egress.** Network is `bridge` for anything synced from CTFd, with no allowlist;
  `none` only applies to local tasks.
- **The sandbox image is yours to build.** `ctf-kali:latest` is not built by this repo.
- **No benchmark yet.** 4/4 on four fixtures that ship with their own mock scripts is a smoke test,
  and the legacy mined corpus stays quarantined behind `--include-unverified`.

## 🧱 Layout

```text
engine/            scheduler, daemon, solver, tool gateway, adapters
  adapters/        ctfd.py, local.py
eval/              tasks/ fixtures, suites/smoke.json
recipes/           4 fixture-verified + 32 source-verified recipes
knowledge/         catalog index, quarantined writeups
skills/            51 skill cards (19 core, 32 imported)
tools/             operator CLIs: submit, triage, writeup, state, bench
phases/            the six-phase operator protocol
config/            engine.json, engine.demo.json, model_routes.json, ctf_policy.json
docs/              runbook, evidence, hardening, ops doctrine, scorecard
```

## 🤝 Contributing

Issues and pull requests are welcome. The highest-value contributions are real benchmark runs against
a named suite and a real model, extra adapters (HTB, rCTF), and recipes with a falsifier you can
actually test. Keep the oracle gate intact — a patch that lets a model mark its own task solved will
be rejected.

## 📄 License

[MIT](LICENSE) © 2026 Mukul Joshi. Use it, fork it, run it on your own team's events.

Imported skill cards keep their upstream licences; see [`skills/imported/NOTICE.md`](skills/imported/NOTICE.md)
and the licence files in that directory.

Built by Mukul Joshi — [cyb3rfy.me](https://cyb3rfy.me)

---

<p align="center"><sub>
jeopardy ctf · ai ctf solver · ctf agent · llm agent · job queue · docker sandbox · ctf writeups ·
ctfd · picoctf · htb · agentic security · python · self-hosted · open source · security automation
</sub></p>
