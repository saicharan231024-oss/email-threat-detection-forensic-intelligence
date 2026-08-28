"""
pipeline.py
Combines every module into one function: analyze_email().
This is what the dashboard (app.py) calls.
"""

from header_forensics import load_email, summarize
from auth_check import auth_summary
from geolocation import geolocate
from domain_intel import domain_summary
from classifier import classify_text, load as load_classifier

_model, _vectorizer = None, None


def _get_classifier():
    global _model, _vectorizer
    if _model is None:
        _model, _vectorizer = load_classifier()
    return _model, _vectorizer


def _extract_body(msg):
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                payload = part.get_payload(decode=True)
                return payload.decode(errors="ignore") if payload else ""
        return ""
    payload = msg.get_payload(decode=True)
    return payload.decode(errors="ignore") if payload else ""


def analyze_email(raw_text):
    msg = load_email(raw_text, is_path=False)
    header_info = summarize(msg)
    domain = header_info["sender_domain"] or ""

    auth = auth_summary(domain, msg) if domain else {"auth_health_score": 0}
    geo = geolocate(header_info["origin_ip_guess"])
    dom = domain_summary(domain) if domain else {"is_new_domain": None}
    body = _extract_body(msg)

    model, vectorizer = _get_classifier()
    nlp_score = classify_text(body, model, vectorizer)

    # Simple, explainable weighted combination -- say this formula out
    # loud in your demo. Being able to explain it beats squeezing out
    # a slightly higher accuracy number from a black box.
    auth_component = 1 - auth.get("auth_health_score", 0)          # weight 0.30
    nlp_component = nlp_score                                       # weight 0.35
    domain_component = 1.0 if dom.get("is_new_domain") else 0.0     # weight 0.20
    geo_component = 0.5 if geo is None else 0.0                     # weight 0.15

    fraud_score = (
        0.30 * auth_component
        + 0.35 * nlp_component
        + 0.20 * domain_component
        + 0.15 * geo_component
    )

    return {
        "header": header_info,
        "auth": auth,
        "geo": geo,
        "domain": dom,
        "nlp_phishing_probability": round(nlp_score, 3),
        "fraud_score": round(fraud_score, 3),
    }


if __name__ == "__main__":
    import sys, json
    if len(sys.argv) < 2:
        print("Usage: python pipeline.py path/to/email.eml")
        sys.exit(1)
    with open(sys.argv[1], "r", errors="ignore") as f:
        raw = f.read()
    result = analyze_email(raw)
    print(json.dumps(result, indent=2, default=str))
