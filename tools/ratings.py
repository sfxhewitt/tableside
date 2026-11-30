#!/usr/bin/env python3
"""Rebuilds ratings.json for Tableside's win chance: a frame-based rating for every player from the World
Snooker Tour's finished matches over the last 18 months (frames won against frames expected, K = 4).
The page blends it with the frames won in the match on (alpha = 48); both values were fitted on
3,447 matches from June 2025 to November 2026 and checked on 1,379 later ones. Standard library only.

    python3 tools/ratings.py      # writes docs/ratings.json
"""
import json, os, sys, time, urllib.parse, urllib.request
from datetime import date, timedelta

K, ALPHA = 4, 48
LIST = "https://matches.snooker.web.gc.wstservices.co.uk/v2"
OUT = os.environ.get("TABLESIDE_RATINGS") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "docs", "ratings.json")


def get(params):
    url = LIST + "?" + urllib.parse.urlencode(params)
    for attempt in range(4):
        try:
            req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "Tableside ratings"})
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.load(r)
        except Exception as e:
            print("retry", attempt, e, file=sys.stderr)
            time.sleep(5 * (attempt + 1))
    raise SystemExit("WST list unreachable")


def fetch(start, end):
    out, a = [], start
    while a < end:
        b = min(end, a + timedelta(days=90))
        page = 1
        while True:
            d = get([("filter", f"startDateTime:gte:{a}"), ("filter", f"startDateTime:lt:{b}"), ("page.number", page), ("page.size", 500)])
            out += d.get("data") or []
            if page * 500 >= (d.get("meta") or {}).get("totalCount", 0) or not d.get("data"):
                break
            page += 1
        a = b
    return out


def matches(data):
    ms = []
    for x in data:
        a = x.get("attributes") or {}
        if a.get("status") != "Completed":
            continue
        fr = (((a.get("history") or {}).get("matchData") or {}).get("matchHistory") or {}).get("frames") or []
        bo = a.get("numberOfFrames") or 0
        if bo < 3 or bo % 2 == 0 or not fr:
            continue
        seq = []
        for f in sorted(fr, key=lambda f: f.get("frameNumber") or 0):
            h, w = f.get("homePlayerPoints") or 0, f.get("awayPlayerPoints") or 0
            if h == w:
                seq = None
                break
            seq.append(1 if h > w else 0)
        hs, as_ = a.get("homePlayerScore"), a.get("awayPlayerScore")
        if not seq or sum(seq) != hs or len(seq) - sum(seq) != as_ or max(hs, as_) != bo // 2 + 1:
            continue
        ms.append((a["startDateTime"], a["homePlayerID"], a["awayPlayerID"], sum(seq), len(seq) - sum(seq)))
    return sorted(ms)


def main():
    end = date.today() + timedelta(days=1)
    ms = matches(fetch(end - timedelta(days=548), end))
    if len(ms) < 500:
        raise SystemExit(f"only {len(ms)} usable matches - keeping the old ratings")
    R = {}
    for _, h, w, fh, fa in ms:
        rh, ra = R.get(h, 1500), R.get(w, 1500)
        d = K * (fh - (fh + fa) / (1 + 10 ** ((ra - rh) / 400)))
        R[h], R[w] = rh + d, ra - d
    out = {"K": K, "alpha": ALPHA, "asOf": ms[-1][0][:10], "matches": len(ms), "r": {k: round(v) for k, v in sorted(R.items())}}
    with open(OUT, "w") as fh:
        json.dump(out, fh, separators=(",", ":"))
    print(f"{len(ms)} matches, {len(R)} players, up to {out['asOf']}")


if __name__ == "__main__":
    main()
