"""
safe_tools.py  --  the "safe buttons" our Honest Detective is allowed to press.

Every tool here ONLY READS the log file. There is deliberately no button that
can edit or delete anything, so the agent physically cannot tamper with evidence.

Each tool returns a dict with:
  - "tool":           which button was pressed (for the audit trail)
  - "summary":        the structured finding
  - "evidence_lines": the exact log lines the finding is based on (so every
                      claim can be quoted word-for-word -- no making things up)
"""

import re
from pathlib import Path

# Default practice log, computed relative to THIS file so it works from any folder.
DEFAULT_LOG = Path(__file__).parent / "sample_logs" / "auth.log"

# Which log the tools currently read. Change it with set_log() to test on other
# files (a clean log, or the real SIFT case data later).
ACTIVE_LOG = DEFAULT_LOG

# Fewer failed logins than this = probably just typos, not a brute-force attack.
BRUTEFORCE_THRESHOLD = 5


def set_log(path):
    """Point all the tools at a different log file."""
    global ACTIVE_LOG
    ACTIVE_LOG = Path(path)
    return ACTIVE_LOG


def _read_lines(log_path):
    """Read the log file and hand back its lines. (Internal helper.)"""
    return Path(log_path).read_text(encoding="utf-8").splitlines()


def count_failed_logins(log_path=None):
    """
    Find failed login attempts and group them by (user, source IP).

    A big pile of failures from one IP against one user = a brute-force attempt.
    """
    log_path = log_path or ACTIVE_LOG
    # Matches lines like: "Failed password for admin from 203.0.113.45 port 54001"
    # The "(?:invalid user )?" part also catches "Failed password for invalid user X".
    pattern = re.compile(
        r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)"
    )

    counts = {}          # (user, ip) -> how many failures
    evidence_lines = []  # the exact lines we matched

    for line in _read_lines(log_path):
        match = pattern.search(line)
        if match:
            user, ip = match.group(1), match.group(2)
            counts[(user, ip)] = counts.get((user, ip), 0) + 1
            evidence_lines.append(line)

    summary = [
        {"user": user, "ip": ip, "failed_attempts": n,
         "looks_like_bruteforce": n >= BRUTEFORCE_THRESHOLD}
        for (user, ip), n in sorted(counts.items(), key=lambda kv: kv[1], reverse=True)
    ]

    return {
        "tool": "count_failed_logins",
        "summary": summary,
        "evidence_lines": evidence_lines,
    }


def list_successful_logins(log_path=None):
    """
    Find logins that SUCCEEDED -- someone actually got in -- with who/where/when.

    A success from the same IP that was just brute-forcing = a likely breach.
    """
    log_path = log_path or ACTIVE_LOG
    pattern = re.compile(
        r"^(\w{3}\s+\d+\s[\d:]+).*Accepted password for (\S+) from (\d+\.\d+\.\d+\.\d+)"
    )

    summary = []
    evidence_lines = []
    for line in _read_lines(log_path):
        match = pattern.search(line)
        if match:
            time, user, ip = match.group(1), match.group(2), match.group(3)
            summary.append({"time": time, "user": user, "ip": ip})
            evidence_lines.append(line)

    return {
        "tool": "list_successful_logins",
        "summary": summary,
        "evidence_lines": evidence_lines,
    }


def find_privilege_events(log_path=None):
    """
    Find signs of someone gaining or keeping power on the machine:
      - sudo commands (running things as root)
      - new user accounts (a UID=0 account is a hidden root backdoor)
    """
    log_path = log_path or ACTIVE_LOG
    sudo_pattern = re.compile(r"sudo:\s+(\S+)\s*:.*COMMAND=(.+)$")
    useradd_pattern = re.compile(r"new user:\s+name=(\S+?),\s+UID=(\d+)")

    summary = []
    evidence_lines = []
    for line in _read_lines(log_path):
        sudo = sudo_pattern.search(line)
        if sudo:
            summary.append({
                "type": "sudo_command",
                "user": sudo.group(1),
                "command": sudo.group(2).strip(),
            })
            evidence_lines.append(line)
            continue

        newuser = useradd_pattern.search(line)
        if newuser:
            name, uid = newuser.group(1), newuser.group(2)
            summary.append({
                "type": "new_user",
                "name": name,
                "uid": uid,
                "is_root_backdoor": uid == "0",
            })
            evidence_lines.append(line)

    return {
        "tool": "find_privilege_events",
        "summary": summary,
        "evidence_lines": evidence_lines,
    }


def get_events_after(time, log_path=None):
    """
    Show all log events at or after a given time (HH:MM:SS).
    Use to see what an attacker did right after breaking in.
    """
    log_path = log_path or ACTIVE_LOG
    # Pull just the HH:MM:SS out of whatever the caller passed in.
    m = re.search(r"(\d{2}:\d{2}:\d{2})", str(time))
    cutoff = m.group(1) if m else str(time)

    line_time = re.compile(r"^\w{3}\s+\d+\s(\d{2}:\d{2}:\d{2})")
    evidence_lines = []
    for line in _read_lines(log_path):
        t = line_time.search(line)
        if t and t.group(1) >= cutoff:
            evidence_lines.append(line)

    return {
        "tool": "get_events_after",
        "summary": {"after": cutoff, "events_found": len(evidence_lines)},
        "evidence_lines": evidence_lines,
    }


def search_log(keyword, log_path=None):
    """Return log lines containing a keyword (case-insensitive)."""
    log_path = log_path or ACTIVE_LOG
    kw = str(keyword).lower()
    evidence_lines = [ln for ln in _read_lines(log_path) if kw in ln.lower()]
    return {
        "tool": "search_log",
        "summary": {"keyword": keyword, "matches": len(evidence_lines)},
        "evidence_lines": evidence_lines,
    }


def assess_risk(log_path=None):
    """
    Compute a TRUSTWORTHY verdict from hard signals in the evidence -- NOT from the
    AI's opinion. This is an architectural guardrail: the final risk call is decided
    by explicit rules over verified data, so the LLM cannot be talked into a wrong
    conclusion.
    """
    log_path = log_path or ACTIVE_LOG
    failed = count_failed_logins(log_path)["summary"]
    logins = list_successful_logins(log_path)["summary"]
    privs = find_privilege_events(log_path)["summary"]

    bruteforce_ips = {r["ip"] for r in failed if r.get("looks_like_bruteforce")}
    breached = any(l["ip"] in bruteforce_ips for l in logins)
    backdoor = any(p.get("type") == "new_user" and p.get("is_root_backdoor") for p in privs)
    malicious_dl = any(
        p.get("type") == "sudo_command"
        and re.search(r"\b(wget|curl)\b.*https?://", p.get("command", ""))
        for p in privs
    )

    signals = {
        "bruteforce_from": sorted(bruteforce_ips),
        "breach_after_bruteforce": breached,
        "root_backdoor_created": backdoor,
        "malicious_download": malicious_dl,
    }
    if breached or backdoor or malicious_dl:
        verdict = "compromised"
    elif bruteforce_ips:
        verdict = "suspicious"
    else:
        verdict = "clean"
    return {"verdict": verdict, "signals": signals}


# All five buttons + descriptions. The AI brain reads this to know what it can press.
TOOLS = {
    "count_failed_logins": {
        "func": count_failed_logins, "args": [],
        "description": "Count failed login attempts grouped by user and source IP. Spots brute-force. No arguments.",
    },
    "list_successful_logins": {
        "func": list_successful_logins, "args": [],
        "description": "List logins that succeeded: who, from where, when. No arguments.",
    },
    "find_privilege_events": {
        "func": find_privilege_events, "args": [],
        "description": "Find sudo/root commands and newly created accounts (UID=0 = root backdoor). No arguments.",
    },
    "get_events_after": {
        "func": get_events_after, "args": ["time"],
        "description": "Show all events at/after a time (format HH:MM:SS). See what happened after a break-in. Arg: time.",
    },
    "search_log": {
        "func": search_log, "args": ["keyword"],
        "description": "Return log lines containing a keyword (an IP, a username, or a word like 'wget'). Arg: keyword.",
    },
}


# ---------------------------------------------------------------------------
# Running this file directly lets you TEST the buttons on their own, no AI yet.
# ---------------------------------------------------------------------------
def _show(result):
    """Pretty-print one button's result so we can eyeball it."""
    print(f"=== {result['tool']} ===")
    summary = result["summary"]
    if not summary:
        print("  (nothing found)")
    elif isinstance(summary, list):
        for row in summary:
            print("  -", row)
    else:
        print("  -", summary)
    print(f"  (backed by {len(result['evidence_lines'])} exact log lines)")
    print()


if __name__ == "__main__":
    _show(count_failed_logins())
    _show(list_successful_logins())
    _show(find_privilege_events())
    _show(get_events_after("02:14:03"))
    _show(search_log("wget"))
