"""
auth_check.py
Checks whether a domain publishes SPF and DMARC records, and does a
light-weight DKIM check (does the email carry a DKIM-Signature
header at all, and which selector/domain does it claim).

This is a presence/policy check, not full DKIM cryptographic
verification -- that's enough to feed a fraud score, and it's a
reasonable place to stop for a hackathon MVP. If you want full DKIM
signature verification later, look at the `dkimpy` package's
`dkim.verify()` function.

Needs: pip install dnspython
"""

import dns.resolver


def _txt_records(name):
    """Return all TXT record strings for a DNS name, or [] if none/error."""
    try:
        answers = dns.resolver.resolve(name, "TXT")
        return [b"".join(r.strings).decode(errors="ignore") for r in answers]
    except Exception:
        return []


def check_spf(domain):
    """SPF is published as a TXT record on the domain itself."""
    for record in _txt_records(domain):
        if record.lower().startswith("v=spf1"):
            return {"present": True, "record": record}
    return {"present": False, "record": None}


def check_dmarc(domain):
    """DMARC is published as a TXT record on _dmarc.<domain>."""
    for record in _txt_records(f"_dmarc.{domain}"):
        if record.lower().startswith("v=dmarc1"):
            policy = "unknown"
            for part in record.split(";"):
                part = part.strip()
                if part.lower().startswith("p="):
                    policy = part.split("=", 1)[1]
            return {"present": True, "record": record, "policy": policy}
    return {"present": False, "record": None, "policy": None}


def check_dkim_header(msg):
    """Presence check: does the message carry a DKIM-Signature header?"""
    sig = msg.get("DKIM-Signature")
    if not sig:
        return {"present": False, "selector": None, "domain": None}
    sig = " ".join(sig.split())  # normalize line-folding whitespace
    fields = dict(p.strip().split("=", 1) for p in sig.split(";") if "=" in p)
    return {
        "present": True,
        "selector": fields.get("s"),
        "domain": fields.get("d"),
    }


def auth_summary(domain, msg):
    spf = check_spf(domain)
    dmarc = check_dmarc(domain)
    dkim = check_dkim_header(msg)

    # Simple 0-1 "authentication health" score -- tune the weights if you like.
    score = 0.0
    if spf["present"]:
        score += 0.4
    if dkim["present"]:
        score += 0.3
    if dmarc["present"] and dmarc.get("policy") in ("quarantine", "reject"):
        score += 0.3
    elif dmarc["present"]:
        score += 0.15

    return {"spf": spf, "dmarc": dmarc, "dkim": dkim, "auth_health_score": round(score, 2)}


if __name__ == "__main__":
    import sys
    d = sys.argv[1] if len(sys.argv) > 1 else "google.com"
    print("SPF:  ", check_spf(d))
    print("DMARC:", check_dmarc(d))
