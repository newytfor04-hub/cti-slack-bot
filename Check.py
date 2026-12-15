#!/usr/bin/env python3
"""SOC Threat Intel -> Slack bot. Run every 15 min (cron / GitHub Actions)."""
import json, os, re, sys, time
from datetime import datetime, timedelta, timezone
import feedparser, requests

WEBHOOK   = os.environ["SLACK_WEBHOOK"]
MIN_CVSS  = float(os.getenv("MIN_CVSS", "7.0"))     # NVD threshold (0 = all CVEs)
MAX_SEND  = int(os.getenv("MAX_PER_RUN", "25"))     # flood protection
KEYWORDS  = [k.strip().lower() for k in os.getenv("NEWS_KEYWORDS", "").split(",") if k.strip()]
STATE     = os.getenv("STATE_FILE", "seen.json")
UA        = {"User-Agent": "cti-slack-bot/1.0"}

FEEDS = {  # name: (url, is_news)  news feeds get keyword/relevance filtering
    "CERT/CC":            ("https://kb.cert.org/vuls/atomfeed/", False),
    "CIS Advisories":     ("https://www.cisecurity.org/feed/advisories", False),
    "CERT-EU":            ("https://cert.europa.eu/publications/security-advisories-rss", False),
    "UK NCSC":            ("https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml", False),
    "Microsoft MSRC":     ("https://api.msrc.microsoft.com/update-guide/rss", False),
    "Cisco PSIRT":        ("https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml", False),
    "Fortinet PSIRT":     ("https://www.fortiguard.com/rss/ir.xml", False),
    "Red Hat Security":   ("https://access.redhat.com/blogs/product-security/feed", False),
    "Palo Alto Unit 42":  ("https://unit42.paloaltonetworks.com/feed/", True),
    "Google Cloud TI":    ("https://cloudblog.withgoogle.com/topics/threat-intelligence/rss/", True),
    "Google Project Zero":("https://googleprojectzero.blogspot.com/feeds/posts/default", True),
    "The Hacker News":    ("https://feeds.feedburner.com/TheHackersNews", True),
    "BleepingComputer":   ("https://www.bleepingcomputer.com/feed/", True),
    "Krebs on Security":  ("https://krebsonsecurity.com/feed/", True),
    "SANS ISC":           ("https://isc.sans.edu/rssfeed.xml", True),
}
HOT = re.compile(r"zero[- ]?day|0-day|actively exploited|exploited in the wild|ransomware|"
                 r"apt\d*|campaign|backdoor|rce|remote code execution|critical|CVE-\d{4}-\d+", re.I)

def load_state():
    if os.path.exists(STATE):
        return json.load(open(STATE)), False
    return {}, True          # first run -> baseline only, no alerts

def save_state(seen):
    cutoff = time.time() - 30 * 86400
    seen = {k: t for k, t in seen.items() if t > cutoff}
    json.dump(seen, open(STATE, "w"))

def get(url, **kw):
    r = requests.get(url, headers=UA, timeout=30, **kw)
    r.raise_for_status()
    return r

def fetch_kev():
    data = get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json").json()
    for v in data["vulnerabilities"]:
        yield {"id": f"kev:{v['cveID']}", "sev": "CRITICAL", "src": "CISA KEV",
               "title": f"ACTIVELY EXPLOITED: {v['cveID']} - {v['vendorProject']} {v['product']}",
               "body": f"{v['shortDescription']}\n*Action:* {v['requiredAction']}\n*Due:* {v['dueDate']}",
               "url": f"https://nvd.nist.gov/vuln/detail/{v['cveID']}"}

def fetch_nvd():
    end = datetime.now(timezone.utc); start = end - timedelta(hours=3)
    fmt = lambda d: d.strftime("%Y-%m-%dT%H:%M:%S.000")
    headers = dict(UA)
    if os.getenv("NVD_API_KEY"): headers["apiKey"] = os.environ["NVD_API_KEY"]
    r = requests.get("https://services.nvd.nist.gov/rest/json/cves/2.0", headers=headers, timeout=60,
                     params={"pubStartDate": fmt(start), "pubEndDate": fmt(end)})
    r.raise_for_status()
    for item in r.json().get("vulnerabilities", []):
        c = item["cve"]; score, sev = 0.0, "UNKNOWN"
        for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if c.get("metrics", {}).get(k):
                m = c["metrics"][k][0]["cvssData"]
                score, sev = m["baseScore"], m.get("baseSeverity", "UNKNOWN"); break
        if score < MIN_CVSS and score != 0.0: continue
        desc = next((d["value"] for d in c["descriptions"] if d["lang"] == "en"), "")
        yield {"id": f"nvd:{c['id']}", "sev": sev, "src": "NVD",
               "title": f"{c['id']} (CVSS {score or 'pending'})", "body": desc[:500],
               "url": f"https://nvd.nist.gov/vuln/detail/{c['id']}"}

def fetch_feed(name, url, is_news):
    d = feedparser.parse(url, agent=UA["User-Agent"])
    if d.bozo and not d.entries: raise RuntimeError(f"bad feed: {d.bozo_exception}")
    for e in d.entries[:30]:
        title, summ = e.get("title", ""), re.sub("<[^>]+>", "", e.get("summary", ""))[:400]
        text = f"{title} {summ}"
        if is_news and not (HOT.search(text) or any(k in text.lower() for k in KEYWORDS)):
            continue
        sev = "HIGH" if re.search(r"critical|zero[- ]?day|exploited|ransomware|rce", text, re.I) else "INFO"
        yield {"id": f"{name}:{e.get('id') or e.get('link')}", "sev": sev, "src": name,
               "title": title, "body": summ, "url": e.get("link", "")}

ICON = {"CRITICAL": ":rotating_light:", "HIGH": ":warning:", "MEDIUM": ":large_yellow_circle:", "INFO": ":newspaper:"}

def send(a):
    text = (f"{ICON.get(a['sev'], ':information_source:')} *[{a['sev']}] {a['title']}*\n"
            f"{a['body']}\n<{a['url']}|Source: {a['src']}>")
    for _ in range(3):
        r = requests.post(WEBHOOK, json={"text": text}, timeout=15)
        if r.status_code == 429: time.sleep(int(r.headers.get("Retry-After", 5))); continue
        r.raise_for_status(); return
    print("slack rate-limited, skipped", a["id"])

def main():
    seen, first_run = load_state()
    sources = [("CISA KEV", fetch_kev), ("NVD", fetch_nvd)] + \
              [(n, (lambda n=n, u=u, w=w: fetch_feed(n, u, w))) for n, (u, w) in FEEDS.items()]
    new, now = [], time.time()
    for name, fn in sources:
        try:
            for a in fn():
                if a["id"] not in seen: new.append(a); seen[a["id"]] = now
        except Exception as ex:
            print(f"[WARN] {name} failed: {ex}", file=sys.stderr)   # one bad feed never stops the rest
    if first_run:
        print(f"Baseline saved ({len(new)} items), no alerts sent."); save_state(seen); return
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    new.sort(key=lambda a: order.get(a["sev"], 3))
    for a in new[:MAX_SEND]: send(a); time.sleep(1)
    if len(new) > MAX_SEND:
        requests.post(WEBHOOK, json={"text": f":inbox_tray: +{len(new)-MAX_SEND} more alerts suppressed this run."})
    print(f"Sent {min(len(new), MAX_SEND)} of {len(new)} new items.")
    save_state(seen)

if __name__ == "__main__":
    main()
