# Honest Detective 🦞🔍

An autonomous AI incident-response agent for the **SANS "Find Evil!"** hackathon —
built to do the one thing today's AI security agents *can't* be trusted to do:
**only claim what the evidence actually proves.**

It investigates a Linux auth log, finds real break-ins, and writes a report where
every statement is either backed by a real log line or honestly flagged as a guess.
Crucially, it **does not invent attacks that aren't there.**

---

## The problem we're solving

AI agents wired to forensic tools (like Protocol SIFT) can investigate fast — but
they **hallucinate**: they mix real findings with confident fiction, and you can't
tell which is which. In incident response, a confident wrong answer is worse than
"I don't know." This project is about making the agent's output **trustworthy**.

## How it works

```mermaid
flowchart TD
    G[Goal: investigate this log] --> L{LLM brain<br/>llama3.1:8b}
    L -->|think → pick a tool| T[Safe tools<br/>READ-ONLY buttons]
    T -->|evidence lines| L
    L -->|enough evidence| R[Draft report<br/>CONFIRMED / INFERRED]
    R --> V[Lie-detector:<br/>does every cited line<br/>exist verbatim in the log?]
    V --> A[Rule-based verdict:<br/>compromised / suspicious / clean<br/>computed from hard signals]
    A --> F[Final report + audit trail]
```

### Three trust layers (this is the whole point)

1. **Read-only tools = architectural guardrail.** The agent only gets buttons that
   *read*. There is no delete/edit button, so it physically cannot tamper with
   evidence. *(Enforced by architecture, not by asking nicely.)*
2. **Lie-detector = evidence verification.** Every log line the agent quotes is
   checked, character-for-character, against the real file. Fabricated lines are
   flagged `UNVERIFIED ✗`. *(Architectural — code, not prompt.)*
3. **Rule-based verdict = judgment ≠ narrative.** The final verdict
   (compromised / suspicious / clean) is computed by explicit rules over the
   verified evidence — **not** by the LLM's opinion. The model writes the story;
   it does not get to decide the conclusion, so it can't be talked into over-claiming.

## The 5 safe tools (`safe_tools.py`)

| Tool | What it finds |
|------|---------------|
| `count_failed_logins` | Brute-force attempts (flags `looks_like_bruteforce` past a threshold) |
| `list_successful_logins` | Who actually got in, from where, when |
| `find_privilege_events` | sudo/root commands + new accounts (UID=0 = backdoor) |
| `get_events_after` | What happened after a given time |
| `search_log` | Lines containing a keyword (IP, user, "wget"…) |

Plus `assess_risk()` — the deterministic verdict engine.

## Files

| File | Role |
|------|------|
| `safe_tools.py` | The read-only tools + the rule-based verdict |
| `agent.py` | The brain: the think→act→observe loop, lie-detector, report |
| `test_honesty.py` | Proves the lie-detector catches a fabricated finding |
| `evaluate.py` | Scorecard: runs the agent on known cases, measures accuracy |
| `sample_logs/` | `auth.log` (a known break-in) and `clean.log` (a normal day) |
| `output/` | Saved report, audit trail, and accuracy report |

## Running it

Requirements: Python 3.x and a local [Ollama](https://ollama.com) with `llama3.1:8b`
pulled. No `pip install` needed — it uses only the standard library and Ollama's
local API.

```bash
python safe_tools.py     # test the 5 tools alone (no AI)
python agent.py          # run the full detective on the compromised log
python test_honesty.py   # prove the lie-detector flags a fabricated finding
python evaluate.py       # score accuracy on both known scenarios
```

## Current results

| Scenario | Verdict | Recall | Hallucinations |
|----------|---------|--------|----------------|
| Compromised server (known break-in) | `compromised` ✓ | 3/3 (100%) | 0 |
| Clean server (no break-in) | `clean` ✓ | n/a | 0 |

On the clean log, the LLM alone leaned toward "suspicious" — the rule-based
guardrail correctly overrode it to `clean`. That correction is the project in a
nutshell.

## Roadmap

- More scenarios (a failed-but-not-breached "suspicious" case; messier logs)
- Wrap the tools as a **custom MCP server** so it plugs into Protocol SIFT
- Run on the SANS SIFT Workstation against real case data (final packaging)

## License

MIT
