#!/usr/bin/env python3
"""Tableside alerts: follows the day's snooker while it's on and sends the moments worth looking up for
(a session about to start, a match starting, a century, a 147 on and a 147 made, a deciding frame, each
result) to an ntfy topic, which the ntfy iPhone app shows on the lock screen, and to Tableside on the phone
(Web Push) when the private key is set. Standard library only, plus `cryptography` for Web Push.

    TABLESIDE_TOPIC=tableside-snooker-m3q8tz python3 alerts.py
    TABLESIDE_DRY=1 python3 alerts.py          # print what would be sent, send nothing

It reads the World Snooker Tour's match list (the one behind wst.tv) and its live scoring service, the
same feeds as the Tableside page. Main-tour events only (qualifiers are left out unless
TABLESIDE_QUALIFIERS=1). It stays quiet about anything already over when it starts, and stops once the
day's play is done.
"""
import base64
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

TOPIC = os.environ.get("TABLESIDE_TOPIC", "tableside-snooker-m3q8tz")  # empty: no ntfy
DRY = os.environ.get("TABLESIDE_DRY", "") == "1"
STATE_FILE = os.environ.get("TABLESIDE_STATE", "tableside-alerts-state.json")
MAX_HOURS = float(os.environ.get("TABLESIDE_MAX_HOURS", "8"))
# Start following this long before the first match. A first match further off than WAIT_HOURS: leave at
# once; nearer than that: wait for it (GitHub's schedule is too patchy to count on a run near the start).
LEAD_MIN = float(os.environ.get("TABLESIDE_LEAD_MIN", "20"))
WAIT_HOURS = float(os.environ.get("TABLESIDE_WAIT_HOURS", "4"))
QUALIFIERS = os.environ.get("TABLESIDE_QUALIFIERS", "") == "1"
APP = "https://sfxhewitt.github.io/tableside/"
WST_LIST = "https://matches.snooker.web.gc.wstservices.co.uk/v2"
WST_GQL = "https://snooker.graph.gc.wstservices.co.uk/graphql"
FIELDS = ("currentBreak homePlayer homePlayerFrames awayPlayerFrames status statusMeta sequenceNumber "
          "matchHistory { frames { frameNumber homePlayerPoints awayPlayerPoints homePlayerFiftyPlusBreaks awayPlayerFiftyPlusBreaks } } "
          "ballsRemaining { possiblePoints red }")
FAMILY_FIRST = {"CHN", "HKG", "TPE", "MAC"}
try:
    from zoneinfo import ZoneInfo
    UK = ZoneInfo("Europe/London")
except Exception:  # pragma: no cover
    UK = timezone.utc


def log(*a):
    print(datetime.now().strftime("%H:%M:%S"), *a, flush=True)


def http_json(url, body=None, timeout=15):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers={"User-Agent": "Mozilla/5.0 (Tableside alerts)", "Accept": "application/json",
                                                         **({"Content-Type": "application/json"} if data else {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


# ---------- Web Push straight to Tableside on the phone (needs the private key; ntfy works without it) ----------
VAPID_KEY = os.environ.get("TABLESIDE_VAPID_KEY", "")
SUBS_TOPIC = os.environ.get("TABLESIDE_SUBS_TOPIC", "tableside-subs-k4w9pd")
SUBS_FILE = os.environ.get("TABLESIDE_SUBS", "tableside-subs.json")


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64u(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class Pusher:
    """Encrypted Web Push (RFC 8291 aes128gcm, VAPID RFC 8292) to every phone that turned alerts on."""

    def __init__(self, pem_path):
        from cryptography.hazmat.primitives import serialization
        with open(pem_path, "rb") as fh:
            self.key = serialization.load_pem_private_key(fh.read(), None)
        self.pub = self.key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        try:
            with open(SUBS_FILE) as fh:
                self.subs = json.load(fh)
        except Exception:
            self.subs = {}
        self.since = "all"
        self.next_intake = 0
        self.tokens = {}

    def save(self):
        with open(SUBS_FILE, "w") as fh:
            json.dump(self.subs, fh)

    def token(self, aud):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
        tok = self.tokens.get(aud)
        if tok and tok[1] - time.time() > 3600:
            return tok[0]
        exp = int(time.time()) + 12 * 3600
        head = b64u(json.dumps({"typ": "JWT", "alg": "ES256"}).encode())
        claims = b64u(json.dumps({"aud": aud, "exp": exp, "sub": "https://sfxhewitt.github.io/tableside/"}).encode())
        r, s_ = decode_dss_signature(self.key.sign(f"{head}.{claims}".encode(), ec.ECDSA(hashes.SHA256())))
        jwt = f"{head}.{claims}.{b64u(r.to_bytes(32, 'big') + s_.to_bytes(32, 'big'))}"
        self.tokens[aud] = (jwt, exp)
        return jwt

    @staticmethod
    def encrypt(sub, payload):
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF

        def hkdf(salt, ikm, info, n):
            return HKDF(algorithm=hashes.SHA256(), length=n, salt=salt, info=info).derive(ikm)
        ua_pub = unb64u(sub["keys"]["p256dh"])
        auth = unb64u(sub["keys"]["auth"])
        eph = ec.generate_private_key(ec.SECP256R1())
        eph_pub = eph.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        shared = eph.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), ua_pub))
        ikm = hkdf(auth, shared, b"WebPush: info\x00" + ua_pub + eph_pub, 32)
        salt = os.urandom(16)
        cek = hkdf(salt, ikm, b"Content-Encoding: aes128gcm\x00", 16)
        nonce = hkdf(salt, ikm, b"Content-Encoding: nonce\x00", 12)
        ct = AESGCM(cek).encrypt(nonce, payload + b"\x02", None)
        return salt + (4096).to_bytes(4, "big") + bytes([len(eph_pub)]) + eph_pub + ct

    def send(self, sub, data):
        from urllib.parse import urlsplit
        u = urlsplit(sub["endpoint"])
        req = urllib.request.Request(sub["endpoint"], data=self.encrypt(sub, json.dumps(data).encode()), method="POST", headers={
            "TTL": "3600", "Urgency": "high", "Content-Encoding": "aes128gcm", "Content-Type": "application/octet-stream",
            "Authorization": f"vapid t={self.token(f'{u.scheme}://{u.netloc}')}, k={b64u(self.pub)}"})
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                return r.status
        except urllib.error.HTTPError as e:
            log("push refused", e.code, e.read()[:200])
            return e.code
        except Exception as e:
            log("push failed", e)
            return 0

    def push(self, title, message, tag=""):
        ok = not self.subs
        for ep, sub in list(self.subs.items()):
            st = self.send(sub, {"title": title, "body": message, "tag": tag, "url": "./index.html"})
            if st in (404, 410):
                log("subscription gone, dropping")
                self.subs.pop(ep, None)
                self.save()
            ok = ok or 200 <= st < 300
        return ok

    def intake(self):
        """New phones leave their subscription in the ntfy mailbox; a test alert confirms each one."""
        if time.time() < self.next_intake:
            return
        self.next_intake = time.time() + 20
        try:
            req = urllib.request.Request(f"https://ntfy.sh/{SUBS_TOPIC}/json?poll=1&since={self.since}", headers={"User-Agent": "Tableside alerts"})
            with urllib.request.urlopen(req, timeout=15) as r:
                lines = r.read().decode().splitlines()
        except Exception as e:
            log("mailbox read failed", e)
            return
        for line in lines:
            try:
                m = json.loads(line)
                self.since = m.get("id") or self.since
                sub = json.loads(m.get("message") or "{}").get("sub") or {}
            except ValueError:
                continue
            ep = sub.get("endpoint")
            if not ep or not (sub.get("keys") or {}).get("p256dh") or ep in self.subs:
                continue
            self.subs[ep] = sub
            self.save()
            log("new phone:", ep[:60])
            st = self.send(sub, {"title": "Tableside alerts are on", "body": "You'll get matches starting, centuries, 147s, deciders and results.", "tag": "welcome"})
            log("test alert", st)


PUSHER = None


def notify(title, message, tags=(), priority=3):
    if DRY:
        log("WOULD SEND:", title, "|", message.replace("\n", " / "))
        return True
    pushed = PUSHER.push(title, message, re.sub(r"\W+", "-", title.lower())[:40]) if PUSHER else True
    if not TOPIC:
        return pushed
    body = {"topic": TOPIC, "title": title, "message": message, "tags": list(tags), "priority": priority, "click": APP}
    req = urllib.request.Request("https://ntfy.sh/", data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    for attempt in range(5):
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                log("sent:", title, "|", message, r.status)
                return True
        except Exception as e:
            log("ntfy failed", attempt, e)
            time.sleep(3 * (attempt + 1))
    return False  # tried again on the next pass


# ---------- WST ----------
def uk_ms(s):
    """WST writes times as UK wall-clock time ("2026-11-29 19:00:00")."""
    m = re.match(r"(\d{4})-(\d\d)-(\d\d)[ T](\d\d):(\d\d)", s or "")
    if not m:
        return 0
    return int(datetime(*map(int, m.groups()), tzinfo=UK).timestamp() * 1000)


def uk_time(ms):
    t = datetime.fromtimestamp(ms / 1000, UK)
    return t.strftime("%-I:%M%p").lower().replace(":00", "")


def uk_today():
    return datetime.now(UK).date()


def short(p):
    if not p:
        return "TBC"
    first, last = p.get("customFirstName") or p.get("firstName") or "", p.get("customSurname") or p.get("surname") or ""
    return (first if p.get("country") in FAMILY_FIRST and first else last) or first or "TBC"


def full(p):
    if not p:
        return "To be decided"
    return " ".join(x for x in (p.get("customFirstName") or p.get("firstName"), p.get("customSurname") or p.get("surname")) if x)


def day_matches():
    t = uk_today()
    q = [("filter", f"startDateTime:gte:{t - timedelta(days=1)}"), ("filter", f"startDateTime:lt:{t + timedelta(days=2)}"), ("page.size", "300")]
    data = http_json(WST_LIST + "?" + urllib.parse.urlencode(q)).get("data") or []
    out = []
    for x in data:
        a = x.get("attributes") or {}
        tour = (a.get("tournament") or {}).get("name") or ""
        if not QUALIFIERS and re.search(r"qualif", tour, re.I):
            continue
        out.append({"id": str(x.get("id")), "start": uk_ms(a.get("startDateTime")), "status": a.get("status") or "", "round": a.get("round") or "",
                    "bo": int(a.get("numberOfFrames") or 0), "home": a.get("homePlayer"), "away": a.get("awayPlayer"),
                    "hs": int(a.get("homePlayerScore") or 0), "as": int(a.get("awayPlayerScore") or 0), "tour": tour,
                    "md": ((a.get("history") or {}).get("matchData"))})
    out.sort(key=lambda m: (m["start"], m["id"]))
    return out


def live_state(mid):
    q = "query($m: ID!) { matchStatus(matchId: $m) { %s } }" % FIELDS
    return (http_json(WST_GQL, {"query": q, "variables": {"m": mid}}).get("data") or {}).get("matchStatus")


def need(bo):
    return bo // 2 + 1


def state_of(m, live):
    """Frames, the frame on now and the break, from the live service when it's further on than the list."""
    s = live if live and (not m["md"] or (live.get("sequenceNumber") or 0) >= (m["md"].get("sequenceNumber") or 0)) else m["md"]
    if not s:
        return {"fh": m["hs"], "fa": m["as"], "in_play": False, "brk": 0, "home_at": None, "frames": [], "cur": None, "rem": -1, "status": m["status"]}
    fr = sorted((s.get("matchHistory") or {}).get("frames") or [], key=lambda f: f.get("frameNumber") or 0)
    fh, fa = int(s.get("homePlayerFrames") or 0), int(s.get("awayPlayerFrames") or 0)
    in_play = s.get("statusMeta") == "IN_PLAY"
    cur = fr[-1] if in_play and len(fr) > fh + fa else None
    br = s.get("ballsRemaining") or {}
    return {"fh": fh, "fa": fa, "in_play": in_play, "brk": int(s.get("currentBreak") or 0) if in_play else 0,
            "home_at": (bool(s.get("homePlayer")) if in_play and s.get("homePlayer") is not None else None),
            "frames": fr[:fh + fa], "cur": cur, "rem": int(br["possiblePoints"]) if cur and br.get("possiblePoints") is not None else -1,
            "status": s.get("status") or m["status"]}


# ---------- the loop ----------
def hand_off():
    """Out of time with play still to come or still on: ask the workflow for a fresh run."""
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a") as fh:
            fh.write("handoff=1\n")


def load_state():
    try:
        with open(STATE_FILE) as fh:
            return json.load(fh)
    except Exception:
        return {}


def save_state(st):
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(st, fh)
    os.replace(tmp, STATE_FILE)


def moments(ms, lives, now_ms):
    """Everything worth an alert that is true right now: (key, title, message, tags, priority)."""
    out = []
    today = [m for m in ms if datetime.fromtimestamp(m["start"] / 1000, UK).date() == uk_today()]
    # A session about to start: the matches due at the same time, 10 minutes before.
    for start in sorted({m["start"] for m in today}):
        due = [m for m in today if m["start"] == start and m["status"] not in ("Live", "Completed")]
        if due and start - 12 * 60000 <= now_ms <= start + 5 * 60000:
            out.append((f"session:{start}", f"Snooker at {uk_time(start)}",
                        " · ".join(f"{short(m['home'])} v {short(m['away'])}" for m in due) + f"\n{due[0]['tour']}, {due[0]['round']}", ("8ball",), 3))
    for m in ms:
        st = state_of(m, lives.get(m["id"]))
        n, mid, H, A = need(m["bo"]), m["id"], short(m["home"]), short(m["away"])
        live = m["status"] == "Live" or st["status"] == "Live"
        over = m["status"] == "Completed" or st["status"] == "Completed" or (m["bo"] and max(st["fh"], st["fa"]) >= n)
        if live and not over:
            out.append((f"{mid}:start", f"{H} v {A} is on", f"{full(m['home'])} v {full(m['away'])} · {m['round']}, best of {m['bo']}", ("8ball",), 3))
        if st["in_play"] and st["home_at"] is not None:
            who, frame = (H if st["home_at"] else A), (st["cur"] or {}).get("frameNumber", st["fh"] + st["fa"] + 1)
            mine = int((st["cur"] or {}).get("homePlayerPoints" if st["home_at"] else "awayPlayerPoints") or 0)
            theirs = int((st["cur"] or {}).get("awayPlayerPoints" if st["home_at"] else "homePlayerPoints") or 0)
            if st["brk"] >= 100:
                out.append((f"{mid}:c:{frame}:{'h' if st['home_at'] else 'a'}", f"Century: {who} on {st['brk']}", f"{H} {st['fh']}–{st['fa']} {A} · frame {frame}", ("100",), 3))
            if st["brk"] >= 80 and st["rem"] >= 0 and st["brk"] + st["rem"] == 147 and mine == st["brk"] and theirs == 0:
                out.append((f"{mid}:max-on:{frame}", f"147 on! {who} on {st['brk']}", f"Every black so far · {H} v {A}, frame {frame}. Get it on.", ("rotating_light",), 5))
        for f in st["frames"]:
            for side, who in (("home", H), ("away", A)):
                if int(f.get(f"{side}PlayerFiftyPlusBreaks") or 0) == 147:
                    out.append((f"{mid}:147:{f.get('frameNumber')}", f"MAXIMUM! {who} makes a 147", f"{H} v {A}, frame {f.get('frameNumber')}", ("trophy", "rotating_light"), 5))
        if m["bo"] >= 3 and st["fh"] == n - 1 and st["fa"] == n - 1 and not over:
            out.append((f"{mid}:decider", f"Decider: {H} v {A}", f"{st['fh']}–{st['fa']}, one frame for the match · {m['round']}", ("fire",), 4))
        if over:
            hw = st["fh"] > st["fa"]
            win, lose = (H, full(m["away"])) if hw else (A, full(m["home"]))
            hi = max([0] + [int(f.get("homePlayerFiftyPlusBreaks") or 0) for f in st["frames"]] + [int(f.get("awayPlayerFiftyPlusBreaks") or 0) for f in st["frames"]])
            wid = ((m["home"] if hw else m["away"]) or {}).get("playerID")
            nxt = next((x for x in ms if x["id"] != mid and x["status"] not in ("Live", "Completed") and x["home"] and x["away"]
                        and wid in (x["home"].get("playerID"), x["away"].get("playerID"))), None)
            tail = (f"\nNext: {short(nxt['home'])} v {short(nxt['away'])}, {datetime.fromtimestamp(nxt['start'] / 1000, UK).strftime('%a')} "
                    f"{uk_time(nxt['start'])}") if nxt else ""
            out.append((f"{mid}:result", f"{win} wins {max(st['fh'], st['fa'])}–{min(st['fh'], st['fa'])}",
                        f"Beat {lose} · {m['round']}" + (f" · top break {hi}" if hi >= 50 else "") + tail, ("trophy",), 4))
    return out


def main():
    global PUSHER
    began = time.time()
    if VAPID_KEY:
        PUSHER = Pusher(VAPID_KEY)
        log("web push on,", len(PUSHER.subs), "phone(s)")
    day = str(uk_today())
    state = load_state()
    if state.get("day") != day:
        state = {"day": day, "sent": [], "primed": False}
    sent = set(state["sent"])
    lives = {}
    log("following", day, "topic", TOPIC or "(none)", "dry" if DRY else "")

    while time.time() - began < MAX_HOURS * 3600:
        try:
            ms = day_matches()
        except Exception as e:
            log("WST list failed:", e)
            time.sleep(20)
            continue
        if str(uk_today()) != state["day"]:  # past midnight: a new day's state, today's matches already alerted stay sent
            state = {"day": str(uk_today()), "sent": sorted(sent), "primed": True}
        for m in ms:
            if m["status"] == "Live":
                try:
                    lives[m["id"]] = live_state(m["id"])
                except Exception as e:
                    log("live read failed", m["id"][:8], e)
        if PUSHER:
            PUSHER.intake()
        now_ms = time.time() * 1000
        out = moments(ms, lives, now_ms)
        today = [m for m in ms if datetime.fromtimestamp(m["start"] / 1000, UK).date() == uk_today()]
        to_come = [m for m in today if m["status"] not in ("Live", "Completed")]
        on_now = any(m["status"] == "Live" for m in ms)

        if not state["primed"]:
            first = min((m["start"] for m in to_come), default=0)
            if not on_now and (not first or first - now_ms > LEAD_MIN * 60000):
                wait = (first - now_ms) / 1000 - LEAD_MIN * 60
                if first and wait <= WAIT_HOURS * 3600:
                    left = MAX_HOURS * 3600 - (time.time() - began)
                    log("next match", uk_time(first), "- waiting", round(min(wait, left) / 60), "min")
                    time.sleep(max(1, min(wait, left)))
                    continue
                log("nothing on soon:", ("next " + uk_time(first)) if first else "no more matches today", "- leaving")
                return
            # First look: everything already true is old news, except a session that's about to start.
            for key, title, msg, tags, pr in out:
                if not key.startswith("session:") or notify(title, msg, tags, pr):
                    sent.add(key)
            state["primed"] = True
        else:
            for key, title, msg, tags, pr in out:
                if key in sent:
                    continue
                if notify(title, msg, tags, pr):
                    sent.add(key)
        state["sent"] = sorted(sent)
        save_state(state)

        if not on_now and not to_come:
            log("the day's play is done")
            return
        if not on_now and to_come:
            first = min(m["start"] for m in to_come)
            if first - now_ms > WAIT_HOURS * 3600e3:
                log("next session", uk_time(first), "is a while off - leaving")
                return
        time.sleep(10 if on_now else 60)
    log("stopped after", MAX_HOURS, "hours - handing over to a fresh run")
    hand_off()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
