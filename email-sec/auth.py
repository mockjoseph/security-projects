"""auth.py: is this email really from the domain the reader sees in From?"""
import re

import hops


def trusted_auth_result(boundary, message):
    """Return the Authentication-Results header written by the boundary server.

    Each header starts with the name of the server that wrote it ("mx.google.com; ...").
    Only the one written by the boundary's 'by' server is trusted; any others could have
    been typed in by the sender. Returns "" if there is no trusted header.
    """
    if not boundary:
        return ""
    for header in message.get("auth_results", []):
        writer = header.split(";", 1)[0].strip().lower()
        if writer == boundary["by"].lower():
            return header
    return ""


def org_domain(domain):
    """Organizational domain: the part a company registers.

    Simple version: the last two labels ("bounce.nytimes.com" -> "nytimes.com").
    Known gap: "example.co.uk" gives "co.uk". Replaced by the RFC 9989 DNS tree
    walk in dns_checks.py.
    """
    labels = domain.lower().rstrip(".").split(".")
    return ".".join(labels[-2:]) if len(labels) >= 2 else domain.lower()


def alignment(domain, from_domain):
    """'strict' if identical, 'relaxed' if same organizational domain, else 'none'."""
    if not domain or not from_domain:
        return "none"
    domain, from_domain = domain.lower().rstrip("."), from_domain.lower().rstrip(".")
    if domain == from_domain:
        return "strict"
    if org_domain(domain) == org_domain(from_domain):
        return "relaxed"
    return "none"


def prove_spf(boundary, message):
    """
    Report Google's SPF result and check it against what we know. No judging here;
    analyze() decides what the result means once it can see DKIM and the sender.

    message:  parsed email dict (from parser.py / the JSON file)
    boundary: the boundary hop from hops.get_boundary()

    returns: dict with
        verdict              pass, fail, softfail, neutral, none, temperror,
                             permerror, or "missing" if there is no trusted result
        checked_ip           the IP Google says it checked
        ip_matches_boundary  checked_ip == the boundary's from_ip
        identity             "mailfrom" (envelope sender) or "helo" (server name)
        checked_domain       the domain SPF was evaluated for
        matches_return_path  checked_domain == the Return-Path domain
        alignment            strict / relaxed / none, compared with the From domain
        verified             None until dns_checks.py does its own SPF check
    """
    result = {
        "verdict": "missing",
        "checked_ip": "",
        "ip_matches_boundary": False,
        "identity": "",
        "checked_domain": "",
        "matches_return_path": False,
        "alignment": "none",
        "verified": None,
    }

    header = trusted_auth_result(boundary, message)
    if not header:
        return result

    # Only look inside the spf= clause, so DKIM or DMARC text can't be matched by mistake.
    clause = re.search(r"\bspf=[^;]*", header)
    if not clause:
        return result
    clause = clause.group(0)

    result["verdict"] = re.match(r"spf=(\w+)", clause).group(1).lower()

    # Google's comment: "designates <ip> as permitted sender" on pass,
    # "does not designate <ip> as permitted sender" on fail.
    ip = re.search(r"\bdesignates?\s+([0-9A-Fa-f:.]+)", clause)
    if ip:
        result["checked_ip"] = ip.group(1)
        result["ip_matches_boundary"] = ip.group(1) == boundary["from_ip"]

    # Which identity SPF checked: the envelope sender, or the HELO name when
    # Return-Path was empty (bounces, some phishing kits).
    mailfrom = re.search(r'smtp\.mailfrom="?([^";\s]+)', clause)
    helo = re.search(r'smtp\.helo="?([^";\s]+)', clause)
    if mailfrom:
        result["identity"] = "mailfrom"
        result["checked_domain"] = mailfrom.group(1).rpartition("@")[2].lower()
    elif helo:
        result["identity"] = "helo"
        result["checked_domain"] = helo.group(1).lower()

    rp_domain = message.get("return_path_domain", "").lower()
    result["matches_return_path"] = bool(rp_domain) and result["checked_domain"] == rp_domain
    result["alignment"] = alignment(result["checked_domain"], message.get("from_domain", ""))

    return result


def parse_dkim_tags(signature: str) -> dict:
    """
    Parse one DKIM-Signature header into {tag: value}.
    Split on ';', then each piece on the FIRST '='; strip all whitespace from values.
    """
    tags = {}
    for piece in signature.split(";"):
        if not piece.strip():
            continue                                   # empty piece after a trailing ';'
        name, _, value = piece.partition("=")          # split at the FIRST '=' only
        tags[name.strip().lower()] = "".join(value.split())
    return tags


def google_dkim_verdicts(header: str) -> list[dict]:
    """
    Pull every dkim= clause out of the trusted Authentication-Results.
    Each -> {"verdict": "pass", "domain": "nytimes.com", "selector": "scph20250409", "b_prefix": "SIzWjmvA"}
    (domain comes from header.d=, or from header.i= after the '@')
    """
    if not header:
        return []

    def field(pattern, clause):
        m = re.search(pattern, clause)
        return m.group(1) if m else ""

    verdicts = []
    for clause in re.findall(r"\bdkim=[^;]*", header):
        domain = field(r"\bheader\.d=([^\s;]+)", clause)
        if not domain:                                   # fall back to header.i=@domain
            domain = field(r"\bheader\.i=([^\s;]+)", clause).rpartition("@")[2]
        verdicts.append({
            "verdict":  field(r"^dkim=(\w+)", clause).lower(),
            "domain":   domain.lower(),
            "selector": field(r"\bheader\.s=([^\s;]+)", clause),
            "b_prefix": field(r"\bheader\.b=([^\s;]+)", clause),
        })
    return verdicts


def match_verdict(tags: dict, verdicts: list[dict]):
    """Find Google's verdict for one signature: by b= prefix first, then by domain + selector.

    Returns the matching verdict dict, or None if nothing matches.
    """
    b_value = tags.get("b", "")
    for v in verdicts:                                 # 1st choice: exact signature
        if v["b_prefix"] and b_value.startswith(v["b_prefix"]):
            return v

    domain = tags.get("d", "").lower()
    selector = tags.get("s", "")
    for v in verdicts:                                 # fallback: same domain and key
        if domain and v["domain"] == domain and v["selector"] == selector:
            return v
    return None


def prove_dkim(boundary, message) -> list[dict]:
    """
    Report each DKIM signature and Google's verdict for it. No judging here.

    message:  parsed email dict
    boundary: boundary hop, used only to pick the trusted Authentication-Results

    returns: one dict per DKIM-Signature (empty list if there are none), each with
        verdict         pass, fail, neutral, none, policy, temperror, permerror,
                        or "missing" if Google reported nothing for this signature
        domain          d= (who signed)
        selector        s= (which key; found at <selector>._domainkey.<domain>)
        algorithm       a=
        signed_at       t= as a Unix timestamp (int), or None
        signed_headers  h= as a lowercase list
        from_signed     True if the From header is protected by the signature
        alignment       strict / relaxed / none, compared with the From domain
        verified        None until dns_checks.py verifies the signature itself
    """
    header = trusted_auth_result(boundary, message)
    verdicts = google_dkim_verdicts(header)
    from_domain = message.get("from_domain", "")

    results = []
    for signature in message.get("dkim_signatures", []):
        tags = parse_dkim_tags(signature)
        match = match_verdict(tags, verdicts)

        try:
            signed_at = int(tags["t"]) if tags.get("t") else None
        except ValueError:                             # malformed t= value
            signed_at = None

        signed_headers = [h.lower() for h in tags.get("h", "").split(":") if h]
        domain = tags.get("d", "").lower()

        results.append({
            "verdict":        match["verdict"] if match else "missing",
            "domain":         domain,
            "selector":       tags.get("s", ""),
            "algorithm":      tags.get("a", ""),
            "signed_at":      signed_at,
            "signed_headers": signed_headers,
            "from_signed":    "from" in signed_headers,
            "alignment":      alignment(domain, from_domain),
            "verified":       None,
        })
    return results



def prove_dmarc(boundary, message, spf: dict, dkim: list[dict]) -> dict:
    """
    Did at least one check pass for the domain the reader sees in From?
    DMARC passes if SPF passed AND aligned, OR any DKIM signature passed AND aligned.

    spf:  result of prove_spf()
    dkim: result of prove_dkim()

    returns: dict with
        verdict             Google's dmarc= verdict, or "missing" if there is none
        our_verdict         "pass" or "fail", worked out from the SPF and DKIM results
        passed_via          which checks carried it: [], ["spf"], ["dkim"] or both
        policy              p=  (none / quarantine / reject), "" if not reported
        subdomain_policy    sp=
        disposition         dis= : what Google actually did with this message
        header_from         the From domain Google evaluated
        matches_from        header_from == our From domain
        agrees_with_google  our_verdict == verdict (only meaningful if verdict isn't "missing")
        verified            None until dns_checks.py reads the DMARC record itself
    """
    from_domain = message.get("from_domain", "").lower()

    passed_via = []
    if spf.get("verdict") == "pass" and spf.get("alignment") != "none":
        passed_via.append("spf")
    if any(d["verdict"] == "pass" and d["alignment"] != "none" for d in dkim):
        passed_via.append("dkim")
    our_verdict = "pass" if passed_via else "fail"

    result = {
        "verdict": "missing",
        "our_verdict": our_verdict,
        "passed_via": passed_via,
        "policy": "",
        "subdomain_policy": "",
        "disposition": "",
        "header_from": "",
        "matches_from": False,
        "agrees_with_google": False,
        "verified": None,
    }

    header = trusted_auth_result(boundary, message)
    clause = re.search(r"\bdmarc=[^;]*", header) if header else None
    if not clause:
        return result
    clause = clause.group(0)

    def field(pattern):
        m = re.search(pattern, clause)
        return m.group(1).lower() if m else ""

    result["verdict"] = field(r"^dmarc=(\w+)")
    result["policy"] = field(r"\bp=(\w+)")
    result["subdomain_policy"] = field(r"\bsp=(\w+)")
    result["disposition"] = field(r"\bdis=(\w+)")
    result["header_from"] = field(r"\bheader\.from=([^\s;]+)")
    result["matches_from"] = bool(from_domain) and result["header_from"] == from_domain
    result["agrees_with_google"] = result["verdict"] == our_verdict
    return result


def _finding(severity, message):
    return {"severity": severity, "source": "auth", "message": message}


def analyze(message) -> list[dict]:
    """Turn the SPF, DKIM and DMARC results into findings. Called by main.py."""
    findings = []
    boundary = hops.get_boundary(message)
    header = trusted_auth_result(boundary, message)
    from_domain = message.get("from_domain", "") or "(no From domain)"

    # --- Which Authentication-Results can be trusted ------------------------------
    if not header:
        findings.append(_finding(
            "med", "No Authentication-Results written by the boundary server; "
                   "SPF, DKIM and DMARC results can't be trusted"))
    untrusted = len(message.get("auth_results", [])) - (1 if header else 0)
    if untrusted > 0:
        findings.append(_finding(
            "med", f"{untrusted} Authentication-Results header(s) not written by the boundary "
                   "server were ignored (possibly inserted by the sender)"))

    spf = prove_spf(boundary, message)
    dkim = prove_dkim(boundary, message)
    dmarc = prove_dmarc(boundary, message, spf, dkim)
    dmarc_ok = dmarc["our_verdict"] == "pass"

    # --- DMARC: the headline result --------------------------------------------
    if dmarc_ok:
        policy = f"p={dmarc['policy']}" if dmarc["policy"] else "no DMARC policy reported"
        findings.append(_finding(
            "info", f"DMARC pass for {from_domain} via {' and '.join(v.upper() for v in dmarc['passed_via'])} ({policy})"))
    elif dmarc["policy"] in ("reject", "quarantine"):
        findings.append(_finding(
            "high", f"DMARC fail: nothing authenticated {from_domain}, whose policy is "
                    f"p={dmarc['policy']} (Google's action: dis={dmarc['disposition'] or '?'})"))
    elif dmarc["verdict"] == "missing":
        findings.append(_finding(
            "med", f"Nothing authenticates {from_domain}: no aligned SPF or DKIM pass, "
                   "and no DMARC result"))
    else:
        findings.append(_finding(
            "med", f"DMARC fail for {from_domain}; its policy is p={dmarc['policy'] or 'none'}, "
                   "so the failure isn't enforced"))

    if dmarc["verdict"] != "missing" and not dmarc["agrees_with_google"]:
        findings.append(_finding(
            "med", f"Our DMARC result ({dmarc['our_verdict']}) differs from Google's "
                   f"({dmarc['verdict']}); check strict alignment or the organizational domain"))
    if dmarc["header_from"] and not dmarc["matches_from"]:
        findings.append(_finding(
            "med", f"Google evaluated DMARC for {dmarc['header_from']}, but From shows {from_domain}"))

    # --- SPF details ------------------------------------------------------------
    if spf["checked_ip"] and not spf["ip_matches_boundary"]:
        findings.append(_finding(
            "med", f"SPF result is about {spf['checked_ip']}, not the boundary IP"))
    if spf["verdict"] == "pass" and spf["alignment"] == "none" and not dmarc_ok:
        findings.append(_finding(
            "med", f"SPF passed for {spf['checked_domain']}, which isn't aligned with From {from_domain}"))
    elif spf["verdict"] in ("fail", "softfail"):
        if dmarc_ok:
            findings.append(_finding(
                "info", f"SPF {spf['verdict']} for {spf['checked_domain']}, but DKIM carried DMARC "
                        "(typical of forwarded mail)"))
        else:
            findings.append(_finding(
                "low", f"SPF {spf['verdict']}: {spf['checked_ip'] or 'the sending server'} isn't "
                       f"permitted to send for {spf['checked_domain'] or 'the envelope domain'}"))
    elif spf["verdict"] == "permerror":
        findings.append(_finding(
            "low", f"SPF record for {spf['checked_domain']} is broken (permerror, often over 10 DNS lookups)"))
    elif spf["verdict"] == "temperror":
        findings.append(_finding("info", "SPF couldn't be checked (temporary DNS error)"))

    # --- DKIM details -----------------------------------------------------------
    if not dkim:
        findings.append(_finding("low", "No DKIM signature"))
    for d in dkim:
        who = f"{d['domain'] or '?'} (s={d['selector'] or '?'})"
        if d["verdict"] == "pass" and d["alignment"] == "none" and not dmarc_ok:
            findings.append(_finding(
                "med", f"DKIM signature from {who} is valid but not aligned with From {from_domain}"))
        elif d["verdict"] in ("fail", "permerror"):
            findings.append(_finding(
                "low", f"DKIM signature from {who} failed (message altered after signing, or forged)"))
        elif d["verdict"] == "missing":
            findings.append(_finding("low", f"No verdict from Google for DKIM signature from {who}"))
        if d["verdict"] == "pass" and not d["from_signed"]:
            findings.append(_finding(
                "med", f"DKIM signature from {who} does not protect the From header"))

    return findings


if __name__ == "__main__":
    # Standalone: python auth.py sample.json
    import json
    import sys

    path = sys.argv[1] if len(sys.argv) > 1 else "sample.json"
    with open(path, "r", encoding="utf-8") as f:
        message = json.load(f)

    boundary = hops.get_boundary(message)
    spf = prove_spf(boundary, message)
    dkim = prove_dkim(boundary, message)
    print("Boundary:", boundary["by"] if boundary else None, boundary["from_ip"] if boundary else "")
    print("SPF:  ", spf)
    for result in dkim:
        print("DKIM: ", result)
    print("DMARC:", prove_dmarc(boundary, message, spf, dkim))
    print()
    for f in analyze(message):
        print(f"[{f['severity']}] {f['source']}: {f['message']}")
