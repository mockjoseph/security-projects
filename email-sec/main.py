"""main.py: run every analyzer on one email and print the findings.
 
Usage:
    python main.py sample.eml      # parse the raw email first
    python main.py sample.json     # or use JSON already written by parser.py
"""
import json
import sys
 
import auth
import hops
from parser import parse_eml
 
# Add each new module here once it exists (sender, links, dns_checks, ...).
ANALYZERS = [hops, auth]
 
SEVERITY_RANK = {"high": 0, "med": 1, "low": 2, "info": 3}
 
 
def load(path):
    """Return the parsed email dict from an .eml or a parser.py .json file."""
    if path.lower().endswith(".json"):
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    return parse_eml(path)
 
 
def run(parsed):
    """Ask every analyzer for findings, most severe first."""
    findings = []
    for analyzer in ANALYZERS:
        findings += analyzer.analyze(parsed)
    return sorted(findings, key=lambda f: SEVERITY_RANK.get(f["severity"], 9))
 
 
def overall(findings):
    """One-word summary for the top of the report."""
    worst = min((SEVERITY_RANK.get(f["severity"], 9) for f in findings), default=3)
    return {0: "HIGH RISK", 1: "SUSPICIOUS", 2: "MINOR ISSUES"}.get(worst, "NO ISSUES FOUND")
 
 
def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
 
    parsed = load(sys.argv[1])
    findings = run(parsed)
 
    print(f"From:    {parsed.get('from_name', '')} <{parsed.get('from_addr', '')}>")
    print(f"Subject: {parsed.get('subject', '')}")
    print(f"Verdict: {overall(findings)}")
    print()
    for f in findings:
        print(f"[{f['severity']:<4}] {f['source']:<5} {f['message']}")
 
 
if __name__ == "__main__":
    main()