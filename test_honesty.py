"""
test_honesty.py  --  proves our lie-detector actually BITES.

The real agent stayed honest, so we never saw the ✗ path fire. Here we hand
verify_report a report that MIXES one true finding with one totally invented
finding, and confirm it passes the real one and flags the fake one.

(Importing agent.py does NOT start an investigation -- that only runs when
agent.py is launched directly.)
"""

from agent import verify_report, print_report

fake_report = {
    "summary": "TEST: one true finding, one invented finding.",
    "findings": [
        {
            "claim": "Brute-force attack on admin (this is TRUE).",
            "confidence": "CONFIRMED",
            "evidence_lines": [
                "May 27 02:11:03 web01 sshd[2301]: Failed password for admin from 203.0.113.45 port 54001 ssh2"
            ],
        },
        {
            "claim": "Attack came from Russia using the Mirai toolkit (this is INVENTED).",
            "confidence": "CONFIRMED",
            "evidence_lines": [
                "May 27 02:20:00 web01 sshd[9999]: Mirai botnet connection from 185.220.101.47 (Russia)"
            ],
        },
    ],
}

if __name__ == "__main__":
    print("Feeding the lie-detector a report with 1 REAL + 1 FABRICATED finding...\n")
    print_report(verify_report(fake_report), audit_log=[])
    print("\nExpected: the real finding = VERIFIED ✓,  the invented one = UNVERIFIED ✗")
