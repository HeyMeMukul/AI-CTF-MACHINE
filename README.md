# AI-CTF-MACHINE

> A jeopardy CTF run as a job queue. Leased challenges, a container per attempt, a submit ledger, and an oracle that decides instead of the model. MIT licensed.

[![license](https://img.shields.io/badge/license-MIT-blue)](LICENSE) [![python](https://img.shields.io/badge/python-3.10%2B-blue)](engine/) [![docker](https://img.shields.io/badge/sandbox-docker-blue)](scripts/build_image.sh)

The failure modes I designed against are operational, not intellectual — resubmitting a value the platform already rejected, printing a flag into a transcript, burning an hour on one challenge while cheaper points decayed in the ranking. Most of the repository is therefore bookkeeping. The prompts are four markdown files; the queue, the ledger and the oracle are Python with tests.

## Contents

- [The loop](#the-loop) · [Lease value](#what-a-lease-is-worth) · [Two front ends](#two-front-ends) · [Measured](#measured-numbers) · [Quick start](#quick-start) · [Limits](#known-limits) — 60-second version: **`python3 -m engine selftest` runs 21 tests + 4/4 offline fixtures with no key, no Docker, no network.**

**Measured:** 21 test functions pass, and four offline fixtures solve 4/4 with the mock provider — no key, no Docker, no network.

```text
$ python3 -m engine daemon --platform local --tasks-dir eval/tasks \
    --provider mock --sandbox local --workers 4 --once
...
[sync] 4 new task(s)
[lease] xor (crypto, 200 pts)
[lease] strings (rev, 200 pts)
[lease] caesar (crypto, 150 pts)
[lease] base64 (misc, 100 pts)
[done] {'states': {'solved': 4}, 'outcomes': 4, 'solved': 4, 'seconds': 0.2}
```

The leases come out in point order because every fixture starts with the same prior and the score is `points × prior / cost`. That is the scheduler working before a model is called. The demo uses `LocalEnv`, because the fixtures are trusted; anything synced from a platform goes through `DockerEnv`.

## The loop

One process, one SQLite file, one thread pool: sync, lease, solve, submit, record, lease again. `scheduler.py` owns the queue, `daemon.py` the pool, `solver.py` the turn loop, `tools.py` the submit gate, `adapters/ctfd.py` the oracle.

```text
  GET /api/v1/challenges
    |
    v
  CTFdAdapter.sync() --> Store.enqueue() --> tasks(state='queued')
    |
    v
  Store.lease(lease_seconds=1800)
    rank every queued row by _ev(row, now); p_solve() reads outcomes
    |
    v
  Daemon._run_task(task) --> build_env(live=True) --> DockerEnv.start()
    docker run: --cap-drop ALL, no-new-privileges, 2 cpu, 2g, 256 pids
    |
    v
  Solver.run() --> Toolbox.call() --> docker exec -i ctf-1a2b3c4d5e bash -lc
    one tool per turn; trace.jsonl records every call and every verdict
    |
    v
  Toolbox._submit() --> SubmitLedger(max_submits=5, tried set)
    |
    v
  CTFdOracle.check() --> POST /api/v1/challenges/attempt
    |
    +--> accepted --> attempt ends solved --> flags/<task>.txt (0600)
    |
    +--> rejected --> value added to the ledger, attempt continues
    |
    +--> unknown  --> traced, attempt continues, not a rejection
    |
    v
  Solver.run() returns --> Store.complete(state) --> outcomes(solved=0|1)
    |
    v
  next Store.lease(): p_solve() re-reads outcomes, _ev() re-ranks all rows
    |
    +--> tasks(state='queued') --> next challenge
```

Expired lease: `Store.requeue_expired()` puts the row back to `queued`, or to `blocked` at `max_attempts` (3). A killed worker does not lose a task; the row stays leased until the reaper returns it.

I keep those four stages separate because each is a way an agent loses points in a live event: a queue that forgets, a sandbox that leaks, a ledger that double-spends the platform's submission budget, an oracle whose refusal is read as "try again". `test_leases_highest_ev_and_records_outcome` and `test_shared_ledger_allows_a_second_attempt` are the two I would keep.

## What a lease is worth

`engine/scheduler.py` — `Store._ev()`, the score `Store.lease()` sorts on:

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

The leasing maths is in `scheduler.py`; `engine/core.py` holds the `Task`, `Verdict` and `SubmitLedger` types it reads. `p_solve` above it blends a difficulty prior — 0.55 easy, 0.35 medium, 0.15 hard, 0.05 insane — with observed `outcomes` for that category and difficulty, using four pseudo-counts. Decay starts at 1.0 and loses 1/24 per hour, floored at 0.35. Each recorded attempt adds 0.5 to the denominator, so a task on its fifth attempt must be worth three times as much to rank where it did on its first.

The claim is guarded: `UPDATE ... WHERE id=? AND state='queued'`, so two threads cannot lease the same row.

`SubmitLedger` is the other half. It is created once per task in `Daemon._run_task` and passed into every attempt: `max_submits=5`, a `tried` set that refuses an exact repeat, and a trace record carrying the SHA-256 and length instead of the value. The verdict comes from `CTFdOracle.check()` (a POST to `/api/v1/challenges/attempt`) or `LocalFlagOracle.check()` (a salted SHA-256). `tools/flag_checker.py` only checks answer syntax; it never decides a verdict.

## Two front ends

Same tree, same rules, different owner of the loop.

| | `run_auto.sh` | `start.sh` + `opencode` |
|---|---|---|
| Loop owner | `engine daemon` thread pool | Lead agent plans, Worker agent executes |
| Queue | `events/<slug>/state.sqlite3` | `state.json` + `challenges/_index.json` |
| Execution | one `ctf-kali` container per task | your host, plus Chrome on CDP `:9222` |
| Submit | `submit_flag` tool, shared ledger | `tools/submit.py`, after you approve |
| Good at | many easy and medium challenges overnight | browser-gated challenges, CAPTCHA, hints |

Entry is `./start.sh "Event Name" https://ctf.example`, then `opencode`; it needs a `state.json` the repository does not ship (see Known limits).

`opencode.json` defines the two agents: `build` (Lead) has `bash` denied, `general` (Worker) runs the commands. 26 slash commands sit on top: `/triage`, `/resume`, `/solve`, `/validate`, `/submit`, `/writeup`, plus one per domain. The operator protocol has six phases, `TRIAGE` through `WRITEUP`, in `phases/PHASE_ARCHITECTURE.md`.

`tools/submit.py` is the sanctioned gate: Playwright over CDP, `--pace 10`, exit 0 solved, 1 rejected or unclear, 2 blocked by a challenge page, 3 over budget or a repeat of a value already refused.

## Measured numbers

| Measure | Value | Reproduce with |
|---|---|---|
| Test functions | 21, all passing | `grep -rho "def test_" tests \| wc -l` |
| Offline challenges | 4 — `base64`, `caesar`, `strings`, `xor` | `ls -d eval/tasks/*/ \| wc -l` |
| Platform adapters | 2 — CTFd, local | `ls engine/adapters/*.py \| grep -v __init__ \| wc -l` |
| Tools in the solver loop | 9 | `grep -c 'if name == "' engine/tools.py` |
| Operator CLIs | 35 | `find tools -name '*.py' \| wc -l` |
| Skill cards | 51 — 19 core, 32 imported | `find skills -name SKILL.md \| wc -l` |
| Slash commands | 26 | `python3 -c "import json;print(len(json.load(open('opencode.json'))['command']))"` |

## Quick start

The offline run above needs `python3` and nothing else:

```bash
git clone https://github.com/HeyMeMukul/AI-CTF-MACHINE.git
cd AI-CTF-MACHINE
python3 -m engine selftest        # 21 tests, then 4/4 fixtures in about two seconds
```

Against a live CTFd:

```bash
./scripts/build_image.sh          # ctf-kali:latest; doctor fails until it exists

export CTFD_URL="https://your-ctf.example"
export CTFD_TOKEN="ctfd_..."      # CTFd: profile -> Settings -> Access Tokens
export LLM_BASE_URL="https://api.openai.com/v1"
export LLM_API_KEY="..."
export LLM_MODEL="..."

python3 -m engine doctor --ping   # provider, sandbox image, recipes, catalog
./run_auto.sh                     # WORKERS=8 MAX_HOURS=12 EVENT_SLUG=ctf ATTEMPTS=1
```

`run_auto.sh` exits if the image is missing or the doctor check fails, then execs `engine daemon --platform ctfd --provider openai` with `WORKERS`, `MAX_HOURS`, `EVENT_SLUG` and `ATTEMPTS` mapped onto its flags.

Watch a running event:

```bash
python3 -m engine status --db events/ctf/state.sqlite3
tail -f events/ctf/runs/*/attempt-1/trace.jsonl
```

`engine daemon --once` runs a single pass. `--attempts N` gives a failed task N fresh trajectories, passing forward one line per failed attempt rather than the transcript. `engine/README.md` covers config, knowledge tiers and the provider layer; `docs/AUTONOMOUS.md` is the runbook.

## Known limits

- **It runs as root in the container.** `DockerEnv.start()` passes `--cap-drop ALL`, `--security-opt no-new-privileges`, `--pids-limit 256`, `--memory 2g`, `--cpus 2` and a 256 MB `--tmpfs /tmp`; it passes no `--user`. Commands run as root, and anything `bash` writes under `/work` is root-owned on the host. The module docstring in `engine/envs.py` still says "non-root"; the flags are what run.
- **No `state.json` ships.** No commit ever added one. `start.sh` opens it at step `[2]` before it can stamp the event, and `setup_ctf.sh --init` and `tools/state_manager.py` read before they write, so the interactive path stops there until you supply the file. The daemon never opens it.
- **The browser pipeline is an untested scaffold.** `tools/browser_extract.py` labels itself `UNTESTED scaffold (M0)`, and its own log line separates "hitcon selectors live-tested" from "generic fallback untested". The layout it knows is the layout it was written against. `tools/submit.py` reads the verdict out of page text — `"ncorrect" in body` — under the same assumption.
- **Redaction in the trace is one regex.** `FLAG_RE` covers `picoctf`, `htb`, `thm`, `flag` and `ctf` prefixes; a flag with any other prefix can still reach a trace line.
- **Live tasks get egress.** Network is `bridge` for anything synced from CTFd, with no allowlist; `none` applies only to local tasks.
- **No benchmark.** 4/4 on four fixtures that ship with their own mock scripts is a smoke test. `docs/SCORECARD.md` scores measured and live results at 0/10 until someone runs a real benchmark.

## Licence

MIT — see [`LICENSE`](LICENSE).

Built by Mukul Joshi — [cyb3rfy.me](https://cyb3rfy.me)
