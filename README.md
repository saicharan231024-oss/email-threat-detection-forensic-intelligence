# SIH26106 — Starter Code

This is real, working code, not pseudocode — every file here has been
run and checked. It pairs with the full step-by-step tutorial; read
that first if you haven't yet, it explains *why* each file works the
way it does, not just how to run it.

## Setup (do this once)

```
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

Sign up free at https://ipinfo.io (no card needed), grab your token, then:

```
export IPINFO_TOKEN=your_token_here     # Windows: setx IPINFO_TOKEN "your_token_here"
```

## Files, in the order you'll build them

| File | What it does | Try it alone with |
|---|---|---|
| `header_forensics.py` | Parses a raw email, finds the sender domain and a first-guess origin IP | `python header_forensics.py sample_email.eml` |
| `auth_check.py` | SPF / DMARC / DKIM presence checks | `python auth_check.py google.com` |
| `classifier.py` | Trains the TF-IDF + Logistic Regression phishing-text model | `python classifier.py your_dataset.csv` |
| `geolocation.py` | IP → city/country/lat/lon via ipinfo.io | `python geolocation.py 8.8.8.8` |
| `domain_intel.py` | WHOIS domain-age lookup | `python domain_intel.py google.com` |
| `pipeline.py` | Combines all of the above into one `analyze_email()` call | `python pipeline.py sample_email.eml` |
| `app.py` | The Streamlit dashboard | `streamlit run app.py` |

`sample_email.eml` is a synthetic phishing-style test email — safe to
use immediately, before you've even downloaded the real dataset, just
to confirm each module runs.

## Order of operations

1. Get `header_forensics.py` and `auth_check.py` working first — no ML, no dataset needed, just parsing.
2. Download the dataset, run `classifier.py your_dataset.csv` once to train it — this creates `phishing_classifier.joblib` and `tfidf_vectorizer.joblib`, which `pipeline.py` and `app.py` both expect to find in this folder.
3. Wire in `geolocation.py` and `domain_intel.py`.
4. Run `pipeline.py` against `sample_email.eml` — if that prints a sensible JSON result, every module is talking to every other module correctly.
5. Only then move to `app.py` — the dashboard is just a UI on top of a pipeline that already works.

## A note on the fraud score formula

`pipeline.py` combines everything with a plain weighted average, not
a second machine-learning model on top. That's deliberate, not a
shortcut you should feel bad about — you can say the exact formula
out loud to a judge, which matters more in a demo than squeezing out
a slightly higher number from something you can't explain.
