"""
agent.py  --  the BRAIN of our Honest Detective.

It uses your local Ollama model (llama3.1:8b) to investigate the log by pressing
the safe buttons in safe_tools.py, then writes a report where every finding is
tagged CONFIRMED / INFERRED and -- the key part -- VERIFIED against the real log.

No pip installs: we talk to Ollama over the local connection it already runs on.
Make sure Ollama is running (your `ollama list` worked, so it is).
"""

import json
import urllib.request
from pathlib import Path

import safe_tools
from safe_tools import TOOLS, DEFAULT_LOG, set_log

MODEL = "llama3.1:8b"
OLLAMA_URL = "http://localhost:11434/api/chat"
MAX_STEPS = 6  # hard cap so the agent can NEVER loop forever


# ---------------------------------------------------------------------------
# Talking to the local AI model
# ---------------------------------------------------------------------------
def ask_llm(messages, force_json=False):
    """Send the conversation to Ollama and return the model's text reply."""
    payload = {"model": MODEL, "messages": messages, "stream": False}
    if force_json:
        payload["format"] = "json"   # tells Ollama to reply with valid JSON
    req = urllib.request.Request(
        OLLAMA_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=180) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return data["message"]["content"]


def parse_json(text):
    """Best-effort: pull a JSON object out of the model's reply."""
    try:
        return json.loads(text)
    except (json.JSONDecodeError, TypeError):
        start, end = text.find("{"), text.rfind("}")
        if start != -1 and end != -1:
            try:
                return json.loads(text[start:end + 1])
            except json.JSONDecodeError:
                return None
        return None


# ---------------------------------------------------------------------------
# The instructions we give the AI
# ---------------------------------------------------------------------------
def tool_menu():
    lines = []
    for name, spec in TOOLS.items():
        args = ", ".join(spec["args"]) if spec["args"] else "none"
        lines.append(f'- {name} (args: {args}): {spec["description"]}')
    return "\n".join(lines)


SYSTEM_PROMPT = f"""You are a careful incident-response analyst investigating a Linux auth log.

You can ONLY learn about the log by using these tools:
{tool_menu()}

Rules:
- Think step by step. Use tools to gather evidence BEFORE drawing conclusions.
- NEVER state a fact you have not seen in a tool's output. Do not invent IP
  addresses, countries, or malware names.
- Reply with ONE JSON object and nothing else.

How to judge what you find (do NOT over-react):
- A few failed logins (1-4) are normal typos, NOT an attack. Only treat failed
  logins as brute-force when the tool flags "looks_like_bruteforce": true.
- Internal IPs (192.168.x, 10.x) doing routine admin like "apt update" are normal.
- Only conclude the system was COMPROMISED with clear evidence: a successful login
  right after a flagged brute-force, a malicious download, or a hidden root/UID=0
  account. If you see none of that, the system is most likely CLEAN.

To use a tool:
  {{"thought": "why you are doing this", "action": "use_tool", "tool": "TOOL_NAME", "args": {{}}}}

When you have gathered enough evidence:
  {{"thought": "why you are done", "action": "finish"}}
"""

REPORT_PROMPT = """Now write your FINAL report as JSON, based ONLY on the tool results above:
{
  "verdict": "compromised" OR "clean" OR "suspicious",
  "findings": [
    {"claim": "short statement of what happened",
     "confidence": "CONFIRMED" or "INFERRED",
     "evidence_lines": ["exact log line(s), copied word-for-word, that prove this"]}
  ],
  "summary": "one short plain-English paragraph"
}
Rules for the report:
- verdict = "clean" if you found no real signs of a break-in.
- Use CONFIRMED only when a log line directly proves the claim. A brute-force claim
  REQUIRES "looks_like_bruteforce": true; otherwise downgrade to INFERRED or drop it.
- Do NOT report normal activity (routine logins, apt update) as an attack finding.
- Copy evidence lines EXACTLY as they appeared. Reply with JSON only.
"""


def build_report(messages):
    """Ask the model for the final report, retrying if it comes back empty."""
    convo = messages + [{"role": "user", "content": REPORT_PROMPT}]
    report = None
    for _ in range(3):
        report = parse_json(ask_llm(convo, force_json=True))
        if report and report.get("findings") is not None and (
                report.get("findings") or report.get("verdict")):
            return report
        convo = convo + [{"role": "user",
                          "content": "That report was empty. Re-read the tool results above "
                                     "and produce the JSON report with verdict + findings."}]
    return report or {"verdict": "unknown", "findings": [], "summary": "(no report produced)"}


# ---------------------------------------------------------------------------
# The investigation loop: think -> press a button -> read result -> repeat
# ---------------------------------------------------------------------------
def run_investigation(goal="Investigate this auth log. Was there a break-in? What happened?",
                      log_path=None):
    if log_path:
        set_log(log_path)  # point all the buttons at this log
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": goal},
    ]
    audit_log = []  # the full think -> act -> observe trail (our audit trail)

    for step in range(1, MAX_STEPS + 1):
        decision = parse_json(ask_llm(messages, force_json=True))

        if not decision:
            messages.append({"role": "user",
                             "content": "That was not valid JSON. Reply with ONE JSON object only."})
            continue

        thought = decision.get("thought", "")
        action = decision.get("action")
        print(f"\n--- Step {step} ---")
        print("thinking:", thought)

        if action == "finish":
            print("agent says: enough evidence gathered.")
            audit_log.append({"step": step, "thought": thought, "action": "finish"})
            break

        if action == "use_tool":
            name = decision.get("tool")
            args = decision.get("args", {}) or {}
            if name not in TOOLS:
                messages.append({"role": "user",
                                 "content": f"Unknown tool '{name}'. Choose from: {', '.join(TOOLS)}."})
                continue
            print(f"pressing button: {name}({args})")
            try:
                result = TOOLS[name]["func"](**args)
            except TypeError as e:
                messages.append({"role": "user", "content": f"Bad arguments for {name}: {e}"})
                continue

            print("found:", json.dumps(result["summary"]))
            audit_log.append({"step": step, "thought": thought, "tool": name,
                              "args": args, "found": result["summary"]})
            observation = json.dumps(
                {"summary": result["summary"], "evidence_lines": result["evidence_lines"]},
                indent=2)
            messages.append({"role": "assistant", "content": json.dumps(decision)})
            messages.append({"role": "user", "content": f"Tool result:\n{observation}\n\nContinue."})
        else:
            messages.append({"role": "user",
                             "content": 'Unknown action. Use "use_tool" or "finish".'})

    # Ask for the final report (with retries), then VERIFY every cited line.
    report = verify_report(build_report(messages))

    # GUARDRAIL: the trustworthy verdict comes from hard rules over the evidence,
    # not the LLM's opinion. We keep the LLM's verdict too, to show the difference.
    risk = safe_tools.assess_risk()
    report["llm_verdict"] = report.get("verdict")
    report["verdict"] = risk["verdict"]
    report["verdict_signals"] = risk["signals"]

    print_report(report, audit_log)

    # Save the report + full audit trail to disk -- these are required deliverables.
    out_dir = Path(__file__).parent / "output"
    out_dir.mkdir(exist_ok=True)
    (out_dir / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (out_dir / "audit_log.json").write_text(json.dumps(audit_log, indent=2), encoding="utf-8")
    print(f"\nSaved report      -> {out_dir / 'report.json'}")
    print(f"Saved audit trail -> {out_dir / 'audit_log.json'}")

    return report, audit_log


# ---------------------------------------------------------------------------
# The lie-detector: does every cited line ACTUALLY exist in the log?
# ---------------------------------------------------------------------------
def _norm(s):
    return " ".join(str(s).split())  # collapse whitespace so spacing doesn't matter


def verify_report(report, log_path=None):
    log_path = log_path or safe_tools.ACTIVE_LOG  # check against whichever log is active
    real_lines = {_norm(l) for l in Path(log_path).read_text(encoding="utf-8").splitlines()}
    for finding in report.get("findings", []):
        checked = []
        for line in finding.get("evidence_lines", []):
            checked.append({"line": line, "verified": _norm(line) in real_lines})
        finding["checked_evidence"] = checked
        finding["verified"] = bool(checked) and all(c["verified"] for c in checked)
    return report


def print_report(report, audit_log):
    print("\n" + "=" * 72)
    print("HONEST DETECTIVE  --  FINAL REPORT")
    print("=" * 72)
    print("\nVerdict: " + str(report.get("verdict", "?")).upper() + "   (rule-based guardrail)")
    if report.get("llm_verdict") and report["llm_verdict"] != report["verdict"]:
        print(f"   note: the AI alone said '{report['llm_verdict']}' -- the guardrail corrected it.")
    print("Signals:", json.dumps(report.get("verdict_signals", {})))
    print("Summary:\n  " + report.get("summary", ""))
    print("\nFindings:")
    for f in report.get("findings", []):
        mark = "VERIFIED ✓" if f.get("verified") else "UNVERIFIED ✗ (possible hallucination!)"
        print(f"\n  [{f.get('confidence', '?')}] {f.get('claim', '')}   -> {mark}")
        for c in f.get("checked_evidence", []):
            tick = "  ✓ real" if c["verified"] else "  ✗ NOT IN LOG"
            print(f"     {tick}:  {c['line']}")
    print("\n" + "=" * 72)
    print(f"Audit trail: {len(audit_log)} steps recorded (every button press logged).")


if __name__ == "__main__":
    run_investigation()
