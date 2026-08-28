"""
domain_intel.py
Looks up basic WHOIS information for a domain -- mainly, how old it
is. A domain that was registered a few days ago and is already
sending "urgent, verify now" emails is a strong red flag.

Needs: pip install python-whois
"""

import datetime
import whois  # this package is imported as "whois" even though pip install python-whois


def domain_age_days(domain):
    try:
        w = whois.whois(domain)
    except Exception:
        return None

    created = w.creation_date
    if isinstance(created, list):  # some registrars return a list of dates
        created = created[0] if created else None
    if not created or isinstance(created, str):
        return None  # missing or an unparsed date string -- skip rather than guess

    age = (datetime.datetime.now() - created.replace(tzinfo=None)).days
    return age


def domain_summary(domain):
    age = domain_age_days(domain)
    return {
        "domain": domain,
        "age_days": age,
        "is_new_domain": (age is not None and age < 30),
    }


if __name__ == "__main__":
    import sys
    d = sys.argv[1] if len(sys.argv) > 1 else "google.com"
    print(domain_summary(d))
