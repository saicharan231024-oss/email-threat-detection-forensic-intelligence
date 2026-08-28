"""
geolocation.py
Looks up a rough real-world location for an IP address using the
free ipinfo.io API. Sign up free at https://ipinfo.io (no card
needed) and put your token in an environment variable so it never
gets committed to your repo:

    export IPINFO_TOKEN=your_token_here        (Mac/Linux)
    setx IPINFO_TOKEN "your_token_here"         (Windows -- open a new
                                                  terminal afterward)

Needs: pip install requests
"""

import os
import requests

IPINFO_TOKEN = os.environ.get("IPINFO_TOKEN", "")


def geolocate(ip):
    """Returns a dict with city/region/country/lat/lon, or None on failure."""
    if not ip:
        return None
    url = f"https://ipinfo.io/{ip}/json"
    params = {"token": IPINFO_TOKEN} if IPINFO_TOKEN else {}
    try:
        resp = requests.get(url, params=params, timeout=5)
        resp.raise_for_status()
        data = resp.json()
    except requests.RequestException:
        return None

    lat, lon = None, None
    if "loc" in data and "," in data["loc"]:
        lat_str, lon_str = data["loc"].split(",")
        lat, lon = float(lat_str), float(lon_str)

    return {
        "ip": ip,
        "city": data.get("city"),
        "region": data.get("region"),
        "country": data.get("country"),
        "org": data.get("org"),
        "lat": lat,
        "lon": lon,
    }


if __name__ == "__main__":
    import sys
    ip = sys.argv[1] if len(sys.argv) > 1 else "8.8.8.8"
    print(geolocate(ip))
