# AI-CTF-MACHINE

Two ways to solve a jeopardy CTF with a model: an interactive Lead/Worker copilot that runs inside OpenCode, and an autonomous daemon that polls CTFd, solves each challenge in a Docker sandbox, and submits only what the platform's oracle accepts.

I wrote it because the hard part of a CTF agent is not the prompt. It is the queue, the sandbox, the submit ledger and the oracle — the four places an agent burns a real event: resubmitting a rejected flag, printing a flag into a transcript, or hanging on one challenge for an hour. Both modes live in the same tree and obey the same evidence rules; they differ in who holds the loop.

## The two modes

| | Interactive | Autonomous |
|---|---|---|
| Entry | `./start.sh "Name" <url>`, then `opencode` | `./run_auto.sh` |
| Who decides | you, with a Lead agent planning and Worker agents executing | the daemon, with no human in the loop |
| Model | two routes in `opencode.json` (`build` = Lead, `general` = Worker) | any OpenAI-compatible `/chat/completions` endpoint |
| Execution | your host plus a Chrome profile on CDP `:9222` | one `ctf-kali:latest` container per task, tools only |
| Queue | `state.json` + `challenges/_index.json` | SQLite `events/<slug>/state.sqlite3`, EV order, leases |
| Submit | `tools/submit.py` after you approve | `submit_flag` tool → CTFd API, capped by a shared ledger |
| Good at | hard, creative, browser-gated challenges | grinding many easy and medium challenges overnight |
| Fails at | anything that needs a CAPTCHA you are not there for | anything that needs a real browser or a human hint |

## How the autonomous loop actually runs

`run_auto.sh` checks the Docker image, runs `engine doctor --ping`, then execs `engine daemon`. One process, a thread pool, a SQLite queue.

1. **sync** — `GET /api/v1/challenges`, skip anything already `solved_by_me`, fetch each detail, download attachments into `events/<slug>/challenges/<task>/given/`, insert with `INSERT OR IGNORE`. A platform outage prints and is retried on the next poll; it does not kill the daemon.
2. **lease** — rank queued rows by expected value and mark one `running` for 1800 s. `EV = p_solve × points × age_decay / (1 + 0.5 × attempts)`, where `p_solve` starts at 0.55 / 0.35 / 0.15 / 0.05 for easy / medium / hard / insane and is smoothed by observed outcomes per category and difficulty. Age decay is `1 − hours/24`, floored at 0.35.
3. **sandbox** — `docker run --rm` on `ctf-kali:latest` with `--cap-drop ALL`, `no-new-privileges`, 2 CPUs, 2 GB, 256 PIDs, the task directory on `/work`, and `--network bridge` for tasks that came from CTFd, `none` otherwise.
4. **solve** — one tool call per turn: `bash`, `read_file`, `write_file`, `list_files`, `http`, `note`, `catalog_search`, `submit_flag`, `finish`. Output is cut to 12k chars and the full text is written to `.engine/artifacts/`. Budget per attempt: 40 steps, 900 s, 200k tokens. Three turns with no tool call, or a call repeated four times over, end the attempt.
5. **oracle** — `submit_flag` posts to `/api/v1/challenges/attempt`. `correct`, `already_solved` and `accepted` end the task. `incorrect` is final for that value; the ledger refuses a repeat. Any other status is recorded `unknown` or `error`, not treated as a rejection.
6. **record** — accepted flag to `events/<slug>/flags/<task>.txt` (mode 0600). Every model call, tool result and verdict to `runs/<task>-<hash>/attempt-N/trace.jsonl`. Flag-shaped strings in tool output and verdicts are replaced with `[REDACTED-FLAG]`; submissions log a SHA-256 and a length.
7. **repeat** — poll every 30 s, requeue expired leases, block a task after 3 attempts, continue until `--max-hours` or Ctrl-C. An exception in one task is printed, recorded, and does not stop the others.

`--attempts N` runs up to N fresh trajectories for a task that did not solve, passing forward a one-line summary of the previous attempt, not the transcript. All attempts share one submit ledger, so retries cannot multiply the platform's submission budget.

## The interactive mode

Same repo, different owner of the loop. `opencode.json` defines two agents. The Lead (`build`) has `bash` denied at the harness level, so it can read, plan and edit but cannot touch a target; the Worker (`general`) runs the commands. 26 slash commands sit on top: `/triage /recon /analyze /exploit /validate /solve /submit /writeup` plus per-domain ones.

- `start.sh` checks dependencies, warms the MCP backends, stamps the event into `state.json`, launches a dedicated Chrome profile, then runs `mcp_doctor.py` and `bench.py`.
- You log in and clear CAPTCHA by hand in that window. `session_check.py` exits 2 while the session is challenged; `captcha_gate.py` re-probes until it clears and never solves anything.
- `tools/submit.py` is the sanctioned submit path: Playwright over CDP, `--pace 10`, 5 submissions per challenge, no resend of a rejected value, exit 0 / 1 / 2 / 3 for solved / rejected / blocked / budget exhausted.
- `tools/autosolve.py` is the cheap offline sweep (flag regex, base64/hex loops, single-byte XOR, Caesar, zip carve). It never submits. Run it as `./run_ctf.sh quickwins`.
- `state.json` is stamped by `start.sh` at bring-up; after that, writes go through `state_manager.py` (`flock`, atomic replace, `.bak`), and workers write artifacts, not state.

## Quick start

Offline, no key, no Docker, no network:

```bash
git clone https://github.com/HeyMeMukul/AI-CTF-MACHINE.git
cd AI-CTF-MACHINE
python3 -m engine selftest          # unit tests + 4-task mock eval, expect 4/4
python3 -m engine daemon --platform local --tasks-dir eval/tasks \
    --provider mock --sandbox local --workers 4 --once
```

Live CTFd, autonomous:

```bash
./scripts/build_image.sh            # builds ctf-kali:latest
export CTFD_URL="https://your-ctf.example"
export CTFD_TOKEN="ctfd_..."        # profile -> Settings -> Access Tokens
export LLM_BASE_URL="https://api.openai.com/v1"
export LLM_API_KEY="..."
export LLM_MODEL="..."
python3 -m engine doctor --ping
./run_auto.sh                       # EVENT_SLUG=ctf, WORKERS=8, MAX_HOURS=12
```

Watch it:

```bash
python3 -m engine status --db events/ctf/state.sqlite3
tail -f events/ctf/runs/*/attempt-1/trace.jsonl
```

Interactive:

```bash
cp -r /path/to/AI-CTF-MACHINE ~/events/my-ctf && cd ~/events/my-ctf
./start.sh "My CTF" https://ctf.example
# log in and clear any CAPTCHA yourself in the Chrome window it opened
python3 tools/session_check.py --url https://ctf.example    # want exit 0
opencode                                                    # /resume, or /solve CHAL-001
```

`start.sh` loads `state.json` at step 2 and this tree does not ship one, so the interactive bring-up exits there until you supply the file. Nothing creates it from scratch: `setup_ctf.sh --init` and `state_manager.py` both read it first. The autonomous path never touches it.

## What it does not do

- **No key, no solving.** `provider.kind=mock` replays scripted tool calls. A real run needs an OpenAI-compatible endpoint, a model id and `LLM_API_KEY`.
- **No turnkey sandbox.** `ctf-kali:latest` is Ubuntu 22.04 plus python3, pwntools, gdb, binutils, netcat, z3, pycryptodome, gmpy2 and sympy. No nmap, no binwalk, no Ghidra, no browser. Add what you need to `Dockerfile.kali-ctf` and rebuild; `doctor` fails while the image is missing.
- **The container is the boundary, and it is root inside.** There is no `--user`, so anything `bash` creates under `/work` is root-owned on the host. Capabilities are dropped and privilege escalation is blocked, but do not treat it as a UID split.
- **Live tasks get egress.** Network is `bridge` for anything that came from CTFd and there is no allowlist. `none` applies only to local tasks.
- **One oracle.** Acceptance is the platform's answer, or a salted SHA-256 for offline fixtures. `tools/flag_checker.py` is a syntax gate; a regex match proves nothing.
- **Event-specific browser code.** `tools/browser_extract.py` says `UNTESTED scaffold` in its own docstring and carries HITCON 2026 selectors with a generic fallback. `submit.py` decides the verdict by looking for `ncorrect` in page text. Both assume a page layout they were written against.
- **Two adapters only.** CTFd and local. HTB and rCTF are not implemented.
- **Redaction is a regex.** `(picoctf|htb|thm|flag|ctf){...}` becomes `[REDACTED-FLAG]`; a flag with a different prefix can still reach a trace line.
- **No benchmark.** The only numbers are 4/4 on mock tasks and 21 tests. `docs/SCORECARD.md` scores measured and live results at 0/10 until someone runs them.

## Layout

```text
engine/            autonomous control plane, stdlib only
  daemon.py        poll, lease, thread pool, record
  scheduler.py     SQLite queue, EV ordering, leases, outcomes
  envs.py          DockerEnv / LocalEnv
  solver.py        tool loop, budget, loop guard, compaction
  tools.py         typed tool gateway, submit ledger, oracle call
  adapters/        ctfd.py, local.py
  cli.py           selftest, eval, run, knowledge, doctor, daemon, init, status, ping
skills/            19 core SKILL.md cards + 32 imported cards
recipes/           4 fixture-tested + 32 source-verified technique cards
knowledge/catalog/ 2,015 entries; search skips the 1,042 unmapped ones
tools/             interactive-mode CLIs (submit, autosolve, triage, ctfusion, ...)
config/            engine.json, ctf_policy.json, model_routes.json
eval/              4 offline tasks with salted hashes and mock scripts
docs/              AUTONOMOUS, LIVE_OPS, HARDENING, SCORECARD, FRAMEWORK_REVIEW
```

`events/`, `runs/`, `flags/`, `*.sqlite3`, `.env` and browser profiles are git-ignored. The template ships no event data. `docs/AUTONOMOUS.md` is the runbook; `engine/README.md` goes deeper on config, knowledge tiers and limits.

## Tests

```bash
python3 -m unittest discover -s tests -v    # 21 tests, incl. a fake CTFd and a daemon->flag run
python3 -m engine selftest                  # same suite + 4/4 mock eval
python3 tools/skill_lint.py                 # 19 skills, 0 failures
python3 tools/framework_lint.py             # exits 1 today: state.json is required and absent
```

## License

MIT. There is no `LICENSE` file in the repository yet; add one before you rely on it.
