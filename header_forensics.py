"""
header_forensics.py
Parses a raw email (.eml) file and pulls out the fields we need
for the rest of the pipeline: sender domain, Received chain, and
a first-guess "origin" IP address.
"""

import email
import ipaddress
import re
from email.utils import parseaddr


def load_email(path_or_text, is_path=True):
    """Load a raw email from a file path or a raw string."""
    if is_path:
        with open(path_or_text, "rb") as f:
            raw = f.read()
        return email.message_from_bytes(raw)
    return email.message_from_string(path_or_text)


def get_sender_domain(msg):
    """Extract the domain from the From address."""
    _, addr = parseaddr(msg.get("From", ""))
    if "@" in addr:
        return addr.split("@")[-1].lower()
    return None


def get_received_chain(msg):
    """Return every Received header, oldest (origin) first."""
    received = msg.get_all("Received", [])
    return list(reversed(received))  # headers are added newest-first


IP_PATTERN = re.compile(r"\[?(\d{1,3}(?:\.\d{1,3}){3})\]?")


def _is_public_ip(ip_str):
    """Private/internal IPs (10.x, 192.168.x, etc.) are never the real origin."""
    try:
        return not ipaddress.ip_address(ip_str).is_private
    except ValueError:
        return False


def guess_origin_ip(msg):
    """
    Heuristic: scan the Received chain oldest-first and return the
    first PUBLIC IPv4 address found. Internal mail relays (10.x,
    192.168.x, ...) show up in the chain too but are never the real
    origin, so we skip them. Real forensic tools handle trusted vs.
    untrusted hops with even more care than this -- this is enough
    for an MVP that gives an honest, explainable answer.
    """
    chain = get_received_chain(msg)
    for header in chain:
        for match in IP_PATTERN.finditer(header):
            ip = match.group(1)
            if _is_public_ip(ip):
                return ip
    return None


def summarize(msg):
    """One-call summary used by the pipeline."""
    return {
        "from": msg.get("From"),
        "subject": msg.get("Subject"),
        "message_id": msg.get("Message-ID"),
        "reply_to": msg.get("Reply-To"),
        "sender_domain": get_sender_domain(msg),
        "received_hops": len(get_received_chain(msg)),
        "origin_ip_guess": guess_origin_ip(msg),
    }


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1:
        m = load_email(sys.argv[1])
        for k, v in summarize(m).items():
            print(f"{k:16s}: {v}")
    else:
        print("Usage: python header_forensics.py path/to/email.eml")
