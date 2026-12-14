# -*- coding: utf-8 -*-
"""
PROJECT: SC-IT BOSS IP INTELLIGENCE MASTER
Developer: CHOWDHURY-VAI
Platform : Windows 10 / Windows 11
Language : Python 3.8+
"""

import os
import sys
import json
import csv
import ssl
import socket
import ipaddress
import threading
import queue
import datetime
import urllib.request
import urllib.error
import urllib.parse
import webbrowser
import re

import tkinter as tk
from tkinter import ttk, messagebox, filedialog, simpledialog

# ---------------------------------------------------------------------------
# CONFIG / CONSTANTS
# ---------------------------------------------------------------------------
APP_NAME = "SC-IT BOSS IP INTELLIGENCE MASTER"
APP_VERSION = "1.0.0"
DEV_NAME = "CHOWDHURY-VAI"
DEV_GITHUB = "https://github.com/chowdhuryvai"
DEV_SITES = [
    "https://www.softkeybazar.com",
    "https://www.crackybay.com",
    "https://www.scitboss.com",
]

# Default AbuseIPDB key provided by user (can be changed in Settings)
DEFAULT_ABUSEIPDB_KEY = "203cbc2be2f63043a6316f74b7fd57edc8cd26d56701139ac842a711064367bb8c76b3183586b2e9"

CONFIG_FILE = os.path.join(os.path.expanduser("~"), ".scitboss_ip_intel_config.json")

# Colors (dark navy + blue/purple accents)
C_BG        = "#0b1220"
C_SIDEBAR   = "#0f172a"
C_CARD      = "#111c33"
C_CARD2     = "#16233f"
C_BORDER    = "#1f2f4f"
C_TEXT      = "#e6eefc"
C_MUTED     = "#8aa0c0"
C_ACCENT    = "#3b82f6"
C_ACCENT2   = "#8b5cf6"
C_GREEN     = "#22c55e"
C_YELLOW    = "#eab308"
C_ORANGE    = "#f97316"
C_RED       = "#ef4444"
C_CYAN      = "#06b6d4"

FONT_TITLE  = ("Segoe UI", 18, "bold")
FONT_H1     = ("Segoe UI", 14, "bold")
FONT_H2     = ("Segoe UI", 11, "bold")
FONT_BODY   = ("Segoe UI", 10)
FONT_SMALL  = ("Segoe UI", 9)
FONT_MONO   = ("Consolas", 10)
FONT_MONO_B = ("Consolas", 11, "bold")

DNSBL_LIST = [
    ("Zen Spamhaus", "zen.spamhaus.org"),
    ("SpamCop", "bl.spamcop.net"),
    ("Barracuda", "b.barracudacentral.org"),
    ("SORBS", "dnsbl.sorbs.net"),
    ("UCEPROTECT L1", "dnsbl-1.uceprotect.net"),
    ("AbuseAt CBL", "cbl.abuseat.org"),
]

UA = "SC-IT-BOSS-IP-Intelligence/1.0 (+https://www.scitboss.com)"

# ---------------------------------------------------------------------------
# CONFIG MANAGEMENT
# ---------------------------------------------------------------------------
def load_config():
    cfg = {
        "abuseipdb_key": DEFAULT_ABUSEIPDB_KEY,
        "virustotal_key": "",
        "otx_key": "",
        "greynoise_key": "",
    }
    try:
        if os.path.exists(CONFIG_FILE):
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            for k in cfg:
                if k in data and data[k]:
                    cfg[k] = data[k]
    except Exception:
        pass
    return cfg


def save_config(cfg):
    try:
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# HTTP HELPER (stdlib only, HTTPS + JSON, timeout, errors)
# ---------------------------------------------------------------------------
def http_get_json(url, headers=None, timeout=15):
    """Return (ok, data_or_error). Never fakes success."""
    req_headers = {"User-Agent": UA, "Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    try:
        req = urllib.request.Request(url, headers=req_headers)
        ctx = ssl.create_default_context()
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            if not raw.strip():
                return False, "Empty response"
            return True, json.loads(raw)
    except urllib.error.HTTPError as e:
        body = ""
        try:
            body = e.read().decode("utf-8", errors="replace")[:300]
        except Exception:
            pass
        return False, f"HTTP {e.code}: {body}"
    except urllib.error.URLError as e:
        return False, f"Network error: {e.reason}"
    except socket.timeout:
        return False, "Timeout"
    except json.JSONDecodeError:
        return False, "Malformed JSON"
    except Exception as e:
        return False, f"Error: {e}"


def http_get_text(url, timeout=10):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        ctx = ssl.create_default_context()
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return True, resp.read().decode("utf-8", errors="replace")
    except Exception as e:
        return False, str(e)


# ---------------------------------------------------------------------------
# IP VALIDATION
# ---------------------------------------------------------------------------
def validate_ip(ip_str):
    ip_str = ip_str.strip()
    if not ip_str:
        return None, "Empty IP address"
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return None, "Invalid IPv4 / IPv6 address"
    if ip.is_private:
        return None, "Private IP address — passive public checks not allowed"
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return None, "Reserved / non-public IP address"
    return ip, None


# ---------------------------------------------------------------------------
# DATA SOURCES
# ---------------------------------------------------------------------------
def get_ipapi_info(ip):
    """ip-api.com free JSON (no key)."""
    url = f"http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,asname,reverse,mobile,proxy,hosting,query"
    ok, data = http_get_json(url, timeout=12)
    if not ok:
        return {"source": "ip-api.com", "status": "error", "error": data}
    if data.get("status") != "success":
        return {"source": "ip-api.com", "status": "error", "error": data.get("message", "failed")}
    return {"source": "ip-api.com", "status": "ok", "data": data}


def get_reverse_dns(ip):
    try:
        host = socket.gethostbyaddr(str(ip))
        return {"status": "ok", "ptr": host[0], "aliases": host[1]}
    except Exception as e:
        return {"status": "unavailable", "error": str(e)}


def get_rdap(ip):
    """RDAP lookup via rdap.org (free, no key)."""
    url = f"https://rdap.org/ip/{ip}"
    ok, data = http_get_json(url, timeout=15)
    if not ok:
        return {"source": "RDAP", "status": "error", "error": data}
    out = {
        "source": "RDAP",
        "status": "ok",
        "handle": data.get("handle"),
        "name": data.get("name"),
        "country": data.get("country"),
        "type": data.get("type"),
        "startAddress": data.get("startAddress"),
        "endAddress": data.get("endAddress"),
        "events": [],
        "entities": [],
        "remarks": [],
    }
    for ev in data.get("events", []) or []:
        out["events"].append({"action": ev.get("eventAction"), "date": ev.get("eventDate")})
    for ent in data.get("entities", []) or []:
        roles = ent.get("roles", [])
        vcard = ent.get("vcardArray", [None, []])[1] if ent.get("vcardArray") else []
        name = None
        for item in vcard:
            if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                name = item[3]
                break
        out["entities"].append({"roles": roles, "name": name})
    for rem in data.get("remarks", []) or []:
        out["remarks"].append(rem.get("description"))
    return out


def check_abuseipdb(ip, api_key):
    if not api_key:
        return {"source": "AbuseIPDB", "status": "unavailable", "error": "API key missing"}
    url = ("https://api.abuseipdb.com/api/v2/check?"
           f"ipAddress={urllib.parse.quote(str(ip))}&maxAgeInDays=365&verbose=true")
    ok, data = http_get_json(url, headers={"Key": api_key, "Accept": "application/json"}, timeout=18)
    if not ok:
        return {"source": "AbuseIPDB", "status": "error", "error": data}
    d = data.get("data", {})
    reports = []
    for r in (d.get("reports") or [])[:50]:
        reports.append({
            "reportedAt": r.get("reportedAt"),
            "categories": r.get("categories"),
            "comment": r.get("comment"),
            "reporterId": r.get("reporterId"),
            "reporterCountryCode": r.get("reporterCountryCode"),
        })
    return {
        "source": "AbuseIPDB",
        "status": "ok",
        "data": {
            "ipAddress": d.get("ipAddress"),
            "isPublic": d.get("isPublic"),
            "ipVersion": d.get("ipVersion"),
            "isWhitelisted": d.get("isWhitelisted"),
            "abuseConfidenceScore": d.get("abuseConfidenceScore"),
            "countryCode": d.get("countryCode"),
            "usageType": d.get("usageType"),
            "isp": d.get("isp"),
            "domain": d.get("domain"),
            "hostnames": d.get("hostnames"),
            "isTor": d.get("isTor"),
            "totalReports": d.get("totalReports"),
            "numDistinctUsers": d.get("numDistinctUsers"),
            "lastReportedAt": d.get("lastReportedAt"),
            "reports": reports,
        }
    }


def check_virustotal(ip, api_key):
    if not api_key:
        return {"source": "VirusTotal", "status": "unavailable", "error": "API key missing"}
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    ok, data = http_get_json(url, headers={"x-apikey": api_key}, timeout=18)
    if not ok:
        return {"source": "VirusTotal", "status": "error", "error": data}
    attr = data.get("data", {}).get("attributes", {})
    stats = attr.get("last_analysis_stats", {})
    return {
        "source": "VirusTotal",
        "status": "ok",
        "data": {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "reputation": attr.get("reputation"),
            "last_analysis_date": attr.get("last_analysis_date"),
            "asn": attr.get("asn"),
            "as_owner": attr.get("as_owner"),
            "country": attr.get("country"),
        }
    }


def check_otx(ip, api_key):
    """AlienVault OTX works with or without a key for basic pulse count."""
    url = f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general"
    headers = {"X-OTX-API-KEY": api_key} if api_key else None
    ok, data = http_get_json(url, headers=headers, timeout=18)
    if not ok:
        return {"source": "AlienVault OTX", "status": "error", "error": data}
    pulses = data.get("pulse_info", {}).get("pulses", []) or []
    pulse_list = []
    for p in pulses[:30]:
        pulse_list.append({
            "name": p.get("name"),
            "created": p.get("created"),
            "modified": p.get("modified"),
            "tags": p.get("tags"),
            "references": p.get("references"),
            "author": (p.get("author") or {}).get("username"),
        })
    return {
        "source": "AlienVault OTX",
        "status": "ok",
        "data": {
            "pulse_count": data.get("pulse_info", {}).get("count", len(pulses)),
            "pulses": pulse_list,
            "tags": data.get("pulse_info", {}).get("tags"),
            "reputation": data.get("reputation"),
        }
    }


def check_greynoise(ip, api_key):
    if not api_key:
        return {"source": "GreyNoise", "status": "unavailable", "error": "API key missing"}
    url = f"https://api.greynoise.io/v3/community/{ip}"
    ok, data = http_get_json(url, headers={"key": api_key}, timeout=15)
    if not ok:
        return {"source": "GreyNoise", "status": "error", "error": data}
    return {
        "source": "GreyNoise",
        "status": "ok",
        "data": {
            "noise": data.get("noise"),
            "riot": data.get("riot"),
            "classification": data.get("classification"),
            "name": data.get("name"),
            "link": data.get("link"),
            "last_seen": data.get("last_seen"),
            "message": data.get("message"),
        }
    }


def check_dnsbl(ip):
    """DNSBL queries (IPv4 only). Returns real listed/unlisted/unavailable."""
    ip_obj = ipaddress.ip_address(str(ip))
    if ip_obj.version != 4:
        return {"source": "DNSBL", "status": "unavailable", "error": "IPv6 DNSBL not supported here"}
    rev = ".".join(reversed(str(ip).split(".")))
    results = []
    for name, zone in DNSBL_LIST:
        query = f"{rev}.{zone}"
        try:
            socket.gethostbyname(query)
            results.append({"name": name, "zone": zone, "status": "LISTED", "detail": "Returned an A record"})
        except socket.herror:
            results.append({"name": name, "zone": zone, "status": "NOT LISTED", "detail": "No record"})
        except socket.gaierror:
            results.append({"name": name, "zone": zone, "status": "UNAVAILABLE", "detail": "DNS lookup failed"})
        except Exception as e:
            results.append({"name": name, "zone": zone, "status": "UNAVAILABLE", "detail": str(e)})
    return {"source": "DNSBL", "status": "ok", "data": results}


# ---------------------------------------------------------------------------
# RISK SCORING (transparent, evidence-based only)
# ---------------------------------------------------------------------------
def compute_risk(results):
    score = 0
    reasons = []
    evidence = []
    missing = []

    abuse = results.get("abuseipdb", {})
    if abuse.get("status") == "ok":
        d = abuse["data"]
        acs = d.get("abuseConfidenceScore") or 0
        if acs > 0:
            score += min(50, int(acs * 0.5))
            reasons.append(f"AbuseIPDB confidence score {acs}%")
            evidence.append("https://www.abuseipdb.com/check/" + str(d.get("ipAddress")))
        total = d.get("totalReports") or 0
        if total >= 10:
            score += 15
            reasons.append(f"{total} total abuse reports")
        elif total >= 1:
            score += 5
            reasons.append(f"{total} abuse report(s)")
        if d.get("isTor"):
            score += 20
            reasons.append("Marked as Tor exit node")
    elif abuse.get("status") == "unavailable":
        missing.append("AbuseIPDB (API key missing)")

    vt = results.get("virustotal", {})
    if vt.get("status") == "ok":
        d = vt["data"]
        mal = d.get("malicious", 0)
        sus = d.get("suspicious", 0)
        if mal:
            score += min(30, mal * 5)
            reasons.append(f"VirusTotal malicious detections: {mal}")
        if sus:
            score += min(10, sus * 2)
            reasons.append(f"VirusTotal suspicious detections: {sus}")
        if d.get("reputation") is not None and d["reputation"] < 0:
            score += 5
            reasons.append(f"VirusTotal reputation {d['reputation']}")
    elif vt.get("status") == "unavailable":
        missing.append("VirusTotal (API key missing)")

    otx = results.get("otx", {})
    if otx.get("status") == "ok":
        d = otx["data"]
        pc = d.get("pulse_count", 0)
        if pc:
            score += min(20, pc * 3)
            reasons.append(f"OTX pulses: {pc}")
    elif otx.get("status") == "unavailable":
        missing.append("AlienVault OTX")

    gn = results.get("greynoise", {})
    if gn.get("status") == "ok":
        d = gn["data"]
        if d.get("noise") is True and d.get("classification") == "malicious":
            score += 20
            reasons.append("GreyNoise malicious scanner")
        elif d.get("noise") is True:
            score += 8
            reasons.append(f"GreyNoise noise ({d.get('classification')})")
        if d.get("riot") is True:
            score -= 10
            reasons.append("GreyNoise RIOT (known benign)")

    dnsbl = results.get("dnsbl", {})
    if dnsbl.get("status") == "ok":
        listed = [r for r in dnsbl["data"] if r["status"] == "LISTED"]
        if listed:
            score += min(25, len(listed) * 8)
            reasons.append(f"Listed on {len(listed)} DNSBL(s): " +
                           ", ".join(r["name"] for r in listed))
    else:
        missing.append("DNSBL")

    ipapi = results.get("ipapi", {})
    if ipapi.get("status") == "ok":
        d = ipapi["data"]
        if d.get("proxy"):
            score += 10
            reasons.append("ip-api proxy flag")
        if d.get("hosting"):
            score += 5
            reasons.append("Hosting / datacenter IP")
        if d.get("mobile"):
            reasons.append("Mobile carrier network")
    else:
        missing.append("ip-api.com")

    score = max(0, min(100, score))

    if score == 0:
        level = "UNKNOWN" if len(missing) >= 2 else "LOW"
    elif score < 25:
        level = "LOW"
    elif score < 50:
        level = "MODERATE"
    elif score < 75:
        level = "HIGH"
    else:
        level = "CRITICAL"

    confidence = "HIGH" if not missing else ("MEDIUM" if len(missing) <= 2 else "LOW")
    return {
        "score": score,
        "level": level,
        "reasons": reasons,
        "evidence": evidence,
        "missing": missing,
        "confidence": confidence,
    }


def compute_freshness(results):
    abuse = results.get("abuseipdb", {})
    dnsbl = results.get("dnsbl", {})
    vt = results.get("virustotal", {})

    has_abuse = False
    if abuse.get("status") == "ok":
        d = abuse["data"]
        if (d.get("abuseConfidenceScore") or 0) > 0 or (d.get("totalReports") or 0) > 0:
            has_abuse = True
    if vt.get("status") == "ok":
        if (vt["data"].get("malicious", 0) or 0) > 0:
            has_abuse = True
    if dnsbl.get("status") == "ok":
        if any(r["status"] == "LISTED" for r in dnsbl["data"]):
            has_abuse = True

    checked = (abuse.get("status") == "ok") + (dnsbl.get("status") == "ok")
    if checked == 0:
        return {"assessment": "Historical data unavailable", "level": "UNKNOWN",
                "detail": "No historical source was reachable."}
    if has_abuse:
        return {"assessment": "Previously reported IP", "level": "HIGH",
                "detail": "Historical abuse / blacklist records found in checked sources."}
    return {"assessment": "No abuse records found in checked sources", "level": "LOW",
            "detail": "Checked sources did not report abuse for this IP. Absence of reports is not proof of safety."}


# ---------------------------------------------------------------------------
# MAIN SCAN ORCHESTRATOR
# ---------------------------------------------------------------------------
def run_full_scan(ip_str, cfg, progress_cb=None, cancel_event=None):
    results = {"ip": ip_str, "timestamp": datetime.datetime.now().isoformat(timespec="seconds")}
    steps = []

    def step(name, fn):
        if cancel_event and cancel_event.is_set():
            results[name] = {"status": "cancelled"}
            return
        if progress_cb:
            progress_cb(f"Querying {name} ...")
        try:
            results[name] = fn()
        except Exception as e:
            results[name] = {"source": name, "status": "error", "error": str(e)}
        steps.append(name)

    step("ipapi", lambda: get_ipapi_info(ip_str))
    step("rdns", lambda: get_reverse_dns(ip_str))
    step("rdap", lambda: get_rdap(ip_str))
    step("dnsbl", lambda: check_dnsbl(ip_str))
    step("abuseipdb", lambda: check_abuseipdb(ip_str, cfg.get("abuseipdb_key", "")))
    step("virustotal", lambda: check_virustotal(ip_str, cfg.get("virustotal_key", "")))
    step("otx", lambda: check_otx(ip_str, cfg.get("otx_key", "")))
    step("greynoise", lambda: check_greynoise(ip_str, cfg.get("greynoise_key", "")))

    results["risk"] = compute_risk(results)
    results["freshness"] = compute_freshness(results)
    return results


# ---------------------------------------------------------------------------
# REPORT EXPORT
# ---------------------------------------------------------------------------
def export_json(results, path):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)


def export_txt(results, path):
    lines = []
    lines.append(f"{APP_NAME} — IP Intelligence Report")
    lines.append("=" * 60)
    lines.append(f"IP Address : {results.get('ip')}")
    lines.append(f"Timestamp  : {results.get('timestamp')}")
    risk = results.get("risk", {})
    lines.append(f"Risk Score : {risk.get('score')} / 100 ({risk.get('level')})")
    lines.append(f"Confidence : {risk.get('confidence')}")
    lines.append("")
    lines.append("Reasons:")
    for r in risk.get("reasons", []) or ["(none)"]:
        lines.append(f"  - {r}")
    lines.append("")
    lines.append("Missing information:")
    for m in risk.get("missing", []) or ["(none)"]:
        lines.append(f"  - {m}")
    lines.append("")
    fr = results.get("freshness", {})
    lines.append(f"Freshness  : {fr.get('assessment')}")
    lines.append(f"Detail     : {fr.get('detail')}")
    lines.append("")
    lines.append("IP Information:")
    ipapi = results.get("ipapi", {})
    if ipapi.get("status") == "ok":
        d = ipapi["data"]
        for k in ["country", "countryCode", "regionName", "city", "isp", "org", "as", "timezone", "mobile", "proxy", "hosting"]:
            lines.append(f"  {k:12s}: {d.get(k)}")
    else:
        lines.append(f"  unavailable: {ipapi.get('error')}")
    lines.append("")
    lines.append("AbuseIPDB:")
    ab = results.get("abuseipdb", {})
    if ab.get("status") == "ok":
        d = ab["data"]
        lines.append(f"  abuseConfidenceScore: {d.get('abuseConfidenceScore')}")
        lines.append(f"  totalReports        : {d.get('totalReports')}")
        lines.append(f"  lastReportedAt      : {d.get('lastReportedAt')}")
        lines.append(f"  isTor               : {d.get('isTor')}")
        lines.append(f"  usageType           : {d.get('usageType')}")
        lines.append(f"  isp                 : {d.get('isp')}")
    else:
        lines.append(f"  unavailable: {ab.get('error')}")
    lines.append("")
    lines.append("DNSBL:")
    dns = results.get("dnsbl", {})
    if dns.get("status") == "ok":
        for r in dns["data"]:
            lines.append(f"  {r['name']:18s}: {r['status']}  ({r['detail']})")
    else:
        lines.append(f"  unavailable: {dns.get('error')}")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


def export_csv(results, path):
    risk = results.get("risk", {})
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["Field", "Value"])
        w.writerow(["IP", results.get("ip")])
        w.writerow(["Timestamp", results.get("timestamp")])
        w.writerow(["Risk Score", risk.get("score")])
        w.writerow(["Risk Level", risk.get("level")])
        w.writerow(["Confidence", risk.get("confidence")])
        w.writerow(["Freshness", results.get("freshness", {}).get("assessment")])
        ipapi = results.get("ipapi", {})
        if ipapi.get("status") == "ok":
            d = ipapi["data"]
            w.writerow(["Country", d.get("country")])
            w.writerow(["ISP", d.get("isp")])
            w.writerow(["ASN", d.get("as")])
        ab = results.get("abuseipdb", {})
        if ab.get("status") == "ok":
            d = ab["data"]
            w.writerow(["Abuse Confidence Score", d.get("abuseConfidenceScore")])
            w.writerow(["Total Reports", d.get("totalReports")])
            w.writerow(["Last Reported", d.get("lastReportedAt")])


def export_html(results, path):
    risk = results.get("risk", {})
    fr = results.get("freshness", {})
    ipapi = results.get("ipapi", {})
    ab = results.get("abuseipdb", {})
    dns = results.get("dnsbl", {})
    otx = results.get("otx", {})
    vt = results.get("virustotal", {})
    rdap = results.get("rdap", {})

    def esc(x):
        return (str(x) if x is not None else "")
    html = []
    html.append("<!DOCTYPE html><html><head><meta charset='utf-8'>")
    html.append(f"<title>{APP_NAME} Report - {esc(results.get('ip'))}</title>")
    html.append("<style>body{background:#0b1220;color:#e6eefc;font-family:Segoe UI,Arial;padding:24px;}")
    html.append(".card{background:#111c33;border:1px solid #1f2f4f;border-radius:12px;padding:16px;margin:12px 0;}")
    html.append("h1{color:#3b82f6}h2{color:#8b5cf6;border-bottom:1px solid #1f2f4f;padding-bottom:6px}")
    html.append("table{border-collapse:collapse;width:100%}td,th{border:1px solid #1f2f4f;padding:6px;text-align:left}")
    html.append(".badge{display:inline-block;padding:2px 8px;border-radius:8px;background:#1f2f4f;margin:2px}")
    html.append("</style></head><body>")
    html.append(f"<h1>{APP_NAME}</h1>")
    html.append(f"<div class='card'><b>IP:</b> {esc(results.get('ip'))}<br><b>Timestamp:</b> {esc(results.get('timestamp'))}<br>")
    html.append(f"<b>Risk Score:</b> {esc(risk.get('score'))}/100 ({esc(risk.get('level'))}) — Confidence: {esc(risk.get('confidence'))}<br>")
    html.append(f"<b>Freshness:</b> {esc(fr.get('assessment'))}</div>")

    html.append("<h2>Risk Reasons</h2><div class='card'>")
    if risk.get("reasons"):
        html.append("<ul>" + "".join(f"<li>{esc(r)}</li>" for r in risk["reasons"]) + "</ul>")
    else:
        html.append("No risk reasons recorded from available sources.")
    if risk.get("missing"):
        html.append("<p><b>Missing information:</b> " + ", ".join(esc(m) for m in risk["missing"]) + "</p>")
    html.append("</div>")

    html.append("<h2>IP Information</h2><div class='card'>")
    if ipapi.get("status") == "ok":
        d = ipapi["data"]
        html.append("<table>")
        for k in ["country", "countryCode", "regionName", "city", "isp", "org", "as", "timezone", "mobile", "proxy", "hosting"]:
            html.append(f"<tr><th>{k}</th><td>{esc(d.get(k))}</td></tr>")
        html.append("</table>")
    else:
        html.append(f"unavailable: {esc(ipapi.get('error'))}")
    html.append("</div>")

    html.append("<h2>AbuseIPDB</h2><div class='card'>")
    if ab.get("status") == "ok":
        d = ab["data"]
        html.append(f"<p>Confidence: {esc(d.get('abuseConfidenceScore'))}% | Total Reports: {esc(d.get('totalReports'))} | Last: {esc(d.get('lastReportedAt'))} | Tor: {esc(d.get('isTor'))}</p>")
        html.append(f"<p>ISP: {esc(d.get('isp'))} | Usage: {esc(d.get('usageType'))}</p>")
        if d.get("reports"):
            html.append("<table><tr><th>Date</th><th>Categories</th><th>Comment</th></tr>")
            for r in d["reports"][:30]:
                html.append(f"<tr><td>{esc(r.get('reportedAt'))}</td><td>{esc(r.get('categories'))}</td><td>{esc(r.get('comment'))}</td></tr>")
            html.append("</table>")
    else:
        html.append(f"unavailable: {esc(ab.get('error'))}")
    html.append("</div>")

    html.append("<h2>DNSBL</h2><div class='card'>")
    if dns.get("status") == "ok":
        html.append("<table><tr><th>List</th><th>Status</th><th>Detail</th></tr>")
        for r in dns["data"]:
            html.append(f"<tr><td>{esc(r['name'])}</td><td>{esc(r['status'])}</td><td>{esc(r['detail'])}</td></tr>")
        html.append("</table>")
    else:
        html.append(f"unavailable: {esc(dns.get('error'))}")
    html.append("</div>")

    html.append("<h2>Other Sources</h2><div class='card'>")
    html.append(f"<p>VirusTotal: {esc(vt.get('status'))} {esc(vt.get('error',''))}</p>")
    html.append(f"<p>OTX: {esc(otx.get('status'))} pulses: {esc((otx.get('data') or {}).get('pulse_count'))}</p>")
    html.append(f"<p>RDAP: {esc(rdap.get('status'))} {esc(rdap.get('name'))}</p>")
    html.append("</div>")

    html.append(f"<p style='color:#8aa0c0'>Developed by {DEV_NAME} — {DEV_GITHUB}</p>")
    html.append("</body></html>")
    with open(path, "w", encoding="utf-8") as f:
        f.write("".join(html))


# ---------------------------------------------------------------------------
# GUI
# ---------------------------------------------------------------------------
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(APP_NAME)
        self.geometry("1360x860")
        self.configure(bg=C_BG)
        self.minsize(1100, 700)
        self.cfg = load_config()
        self.scan_results = None
        self.scan_history = []
        self.cancel_event = threading.Event()
        self.q = queue.Queue()
        self.current_page = "dashboard"

        self._build_style()
        self._build_layout()
        self._show_page("dashboard")
        self.after(100, self._poll_queue)

    def _build_style(self):
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure("TCombobox", fieldbackground=C_CARD2, background=C_CARD2,
                        foreground=C_TEXT, arrowcolor=C_TEXT)
        style.configure("Vertical.TScrollbar", background=C_CARD2, troughcolor=C_BG,
                        bordercolor=C_BORDER, arrowcolor=C_TEXT)
        style.configure("Treeview", background=C_CARD, fieldbackground=C_CARD,
                        foreground=C_TEXT, bordercolor=C_BORDER, rowheight=26)
        style.configure("Treeview.Heading", background=C_CARD2, foreground=C_TEXT,
                        font=FONT_H2)

    def _build_layout(self):
        # Sidebar
        self.sidebar = tk.Frame(self, bg=C_SIDEBAR, width=230)
        self.sidebar.pack(side="left", fill="y")
        self.sidebar.pack_propagate(False)

        brand = tk.Frame(self.sidebar, bg=C_SIDEBAR)
        brand.pack(fill="x", padx=16, pady=(18, 6))
        logo = tk.Label(brand, text="N", bg=C_ACCENT, fg="white",
                        font=("Segoe UI", 14, "bold"), width=2, height=1)
        logo.pack(side="left")
        tbox = tk.Frame(brand, bg=C_SIDEBAR)
        tbox.pack(side="left", padx=8)
        tk.Label(tbox, text="NETWATCH", bg=C_SIDEBAR, fg=C_TEXT,
                 font=("Segoe UI", 12, "bold")).pack(anchor="w")
        tk.Label(tbox, text="Threat Operations", bg=C_SIDEBAR, fg=C_MUTED,
                 font=FONT_SMALL).pack(anchor="w")

        tk.Frame(self.sidebar, bg=C_BORDER, height=1).pack(fill="x", padx=12, pady=10)

        nav_items = [
            ("dashboard", "Overview", "▦"),
            ("ipinfo", "IP Information", "◈"),
            ("history", "IP History", "⏱"),
            ("abuse", "Abuse Reports", "⚠"),
            ("blacklist", "Blacklist Check", "☰"),
            ("vpn", "VPN / Proxy / Tor", "◉"),
            ("risk", "Risk Assessment", "◈"),
            ("scanhistory", "Scan History", "⏱"),
            ("settings", "Settings", "⚙"),
            ("about", "About Developer", "★"),
        ]
        self.nav_buttons = {}
        for key, label, icon in nav_items:
            btn = tk.Button(self.sidebar, text=f"  {icon}   {label}", anchor="w",
                            bg=C_SIDEBAR, fg=C_TEXT, activebackground=C_CARD2,
                            activeforeground=C_TEXT, bd=0, font=FONT_BODY,
                            padx=12, pady=10, cursor="hand2",
                            command=lambda k=key: self._show_page(k))
            btn.pack(fill="x", padx=10, pady=2)
            self.nav_buttons[key] = btn

        # User footer
        tk.Frame(self.sidebar, bg=C_SIDEBAR, height=100).pack(side="bottom", fill="x")
        userbox = tk.Frame(self.sidebar, bg=C_CARD2, bd=0)
        userbox.pack(fill="x", padx=12, pady=12)
        tk.Label(userbox, text="DEVELOPER", bg=C_CARD2, fg=C_MUTED, font=FONT_SMALL).pack(anchor="w", padx=12, pady=(8, 0))
        tk.Label(userbox, text=DEV_NAME, bg=C_CARD2, fg=C_TEXT, font=FONT_H2).pack(anchor="w", padx=12, pady=(0, 8))

        # Main frame
        self.main = tk.Frame(self, bg=C_BG)
        self.main.pack(side="left", fill="both", expand=True)

        # Top bar
        top = tk.Frame(self.main, bg=C_BG)
        top.pack(fill="x", padx=24, pady=(18, 10))
        self.title_lbl = tk.Label(top, text="Risk IP Intelligence", bg=C_BG, fg=C_TEXT, font=FONT_TITLE)
        self.title_lbl.pack(side="left")
        tk.Button(top, text="⟳ Refresh", bg=C_CARD2, fg=C_TEXT, bd=0, padx=12, pady=6,
                  activebackground=C_ACCENT, activeforeground="white",
                  command=self._on_refresh).pack(side="right")

        # Content container
        self.content = tk.Frame(self.main, bg=C_BG)
        self.content.pack(fill="both", expand=True, padx=24, pady=10)

        self.pages = {}

    # ---------------- Page switching ----------------
    def _show_page(self, key):
        self.current_page = key
        for k, b in self.nav_buttons.items():
            b.configure(bg=C_ACCENT if k == key else C_SIDEBAR,
                        fg="white" if k == key else C_TEXT)
        for child in self.content.winfo_children():
            child.destroy()
        self._clear_pages()
        builder = {
            "dashboard": self._page_dashboard,
            "ipinfo": self._page_ipinfo,
            "history": self._page_history,
            "abuse": self._page_abuse,
            "blacklist": self._page_blacklist,
            "vpn": self._page_vpn,
            "risk": self._page_risk,
            "scanhistory": self._page_scanhistory,
            "settings": self._page_settings,
            "about": self._page_about,
        }.get(key, self._page_dashboard)
        builder()

    def _clear_pages(self):
        pass

    # ---------------- Reusable widgets ----------------
    def _card(self, parent, padx=16, pady=14, bg=C_CARD):
        outer = tk.Frame(parent, bg=C_BORDER)
        outer.pack(fill="x", padx=0, pady=6)
        inner = tk.Frame(outer, bg=bg)
        inner.pack(fill="both", expand=True, padx=1, pady=1)
        box = tk.Frame(inner, bg=bg)
        box.pack(fill="both", expand=True, padx=padx, pady=pady)
        return box

    def _section_title(self, parent, text, right=None):
        bar = tk.Frame(parent, bg=C_BG)
        bar.pack(fill="x", padx=0, pady=(14, 4))
        tk.Label(bar, text=text, bg=C_BG, fg=C_TEXT, font=FONT_H1).pack(side="left")
        if right:
            tk.Label(bar, text=right, bg=C_BG, fg=C_MUTED, font=FONT_SMALL).pack(side="right")

    # ---------------- DASHBOARD ----------------
    def _page_dashboard(self):
        self.title_lbl.configure(text="Risk IP Intelligence")
        # Search bar + Scan button
        search_card = self._card(self.content, padx=18, pady=14)
        row = tk.Frame(search_card, bg=C_CARD)
        row.pack(fill="x")

        tk.Label(row, text="IP Address", bg=C_CARD, fg=C_MUTED, font=FONT_SMALL).pack(anchor="w")
        entry_row = tk.Frame(row, bg=C_CARD)
        entry_row.pack(fill="x", pady=(4, 8))

        self.ip_entry = tk.Entry(entry_row, bg=C_CARD2, fg=C_TEXT, insertbackground=C_TEXT,
                                 bd=0, font=FONT_MONO, highlightthickness=1,
                                 highlightbackground=C_BORDER, highlightcolor=C_ACCENT)
        self.ip_entry.pack(side="left", fill="x", expand=True, ipady=8, padx=(0, 8))
        self.ip_entry.bind("<Return>", lambda e: self._on_scan())

        tk.Button(entry_row, text="Copy IP", bg=C_CARD2, fg=C_TEXT, bd=0, padx=12, pady=8,
                  activebackground=C_ACCENT, activeforeground="white",
                  command=self._copy_ip).pack(side="left", padx=4)

        tk.Button(entry_row, text="Clear All", bg=C_CARD2, fg=C_TEXT, bd=0, padx=12, pady=8,
                  activebackground=C_ACCENT, activeforeground="white",
                  command=self._clear_all).pack(side="left", padx=4)

        self.scan_btn = tk.Button(entry_row, text="▶  SCAN IP", bg=C_ACCENT, fg="white",
                                  bd=0, padx=20, pady=8, font=FONT_H2,
                                  activebackground=C_ACCENT2, activeforeground="white",
                                  cursor="hand2", command=self._on_scan)
        self.scan_btn.pack(side="left", padx=(8, 0))

        # Progress + status
        prog_row = tk.Frame(search_card, bg=C_CARD)
        prog_row.pack(fill="x", pady=(6, 0))
        self.progress = ttk.Progressbar(prog_row, mode="indeterminate")
        self.progress.pack(side="left", fill="x", expand=True, padx=(0, 12))
        self.status_lbl = tk.Label(prog_row, text="Ready", bg=C_CARD, fg=C_MUTED, font=FONT_SMALL)
        self.status_lbl.pack(side="left")

        # Summary cards
        self.cards_frame = tk.Frame(self.content, bg=C_BG)
        self.cards_frame.pack(fill="x", pady=(4, 0))
        self._render_summary_cards()

        # Highest priority + recommended response
        mid = tk.Frame(self.content, bg=C_BG)
        mid.pack(fill="x", pady=4)
        mid.columnconfigure(0, weight=1)
        mid.columnconfigure(1, weight=1)

        self.hp_frame = tk.Frame(mid, bg=C_BORDER)
        self.hp_frame.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        self.hp_inner = tk.Frame(self.hp_frame, bg=C_CARD)
        self.hp_inner.pack(fill="both", expand=True, padx=1, pady=1)

        self.resp_frame = tk.Frame(mid, bg=C_BORDER)
        self.resp_frame.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
        self.resp_inner = tk.Frame(self.resp_frame, bg=C_CARD)
        self.resp_inner.pack(fill="both", expand=True, padx=1, pady=1)
        self._render_priority_cards()

        # Risk controls
        self.controls_frame = self._card(self.content, padx=18, pady=14)
        self._render_controls()

        # Risk cards (list of scanned IPs)
        self.riskcards_frame = tk.Frame(self.content, bg=C_BG)
        self.riskcards_frame.pack(fill="x", pady=4)
        self._render_risk_cards()

        # Details table
        self.table_card = self._card(self.content, padx=14, pady=10)
        self._render_details_table()

        # Export buttons
        exp = tk.Frame(self.content, bg=C_BG)
        exp.pack(fill="x", pady=(10, 0))
        for label, cmd in [("Export HTML", self._export_html),
                           ("Export JSON", self._export_json),
                           ("Export CSV", self._export_csv),
                           ("Export TXT", self._export_txt)]:
            tk.Button(exp, text=label, bg=C_CARD2, fg=C_TEXT, bd=0, padx=12, pady=6,
                      activebackground=C_ACCENT, activeforeground="white", command=cmd).pack(side="left", padx=4)

    def _render_summary_cards(self):
        for c in self.cards_frame.winfo_children():
            c.destroy()
        vals = [("Total Risk IPs", "0"), ("High Risk", "0"),
                ("Medium Risk", "0"), ("Average Score", "0")]
        if self.scan_history:
            scores = [h["risk"]["score"] for h in self.scan_history]
            high = sum(1 for h in self.scan_history if h["risk"]["level"] in ("HIGH", "CRITICAL"))
            med = sum(1 for h in self.scan_history if h["risk"]["level"] == "MODERATE")
            avg = int(sum(scores) / len(scores)) if scores else 0
            vals = [("Total Risk IPs", str(len(self.scan_history))),
                    ("High Risk", str(high)),
                    ("Medium Risk", str(med)),
                    ("Average Score", str(avg))]
        for label, value in vals:
            f = tk.Frame(self.cards_frame, bg=C_BORDER)
            f.pack(side="left", fill="x", expand=True, padx=4)
            inner = tk.Frame(f, bg=C_CARD)
            inner.pack(fill="both", expand=True, padx=1, pady=1)
            tk.Label(inner, text=label, bg=C_CARD, fg=C_MUTED, font=FONT_SMALL).pack(anchor="w", padx=14, pady=(12, 0))
            tk.Label(inner, text=value, bg=C_CARD, fg=C_TEXT, font=("Segoe UI", 22, "bold")).pack(anchor="w", padx=14, pady=(0, 12))

    def _render_priority_cards(self):
        for w in self.hp_inner.winfo_children():
            w.destroy()
        for w in self.resp_inner.winfo_children():
            w.destroy()
        if not self.scan_history:
            tk.Label(self.hp_inner, text="Highest Priority IP", bg=C_CARD, fg=C_MUTED,
                     font=FONT_H1).pack(anchor="w", padx=16, pady=(12, 0))
            tk.Label(self.hp_inner, text="No scans yet. Enter an IP and click SCAN IP.",
                     bg=C_CARD, fg=C_MUTED, font=FONT_BODY).pack(anchor="w", padx=16, pady=(4, 16))
            tk.Label(self.resp_inner, text="Recommended Response", bg=C_CARD, fg=C_MUTED,
                     font=FONT_H1).pack(anchor="w", padx=16, pady=(12, 0))
            tk.Label(self.resp_inner, text="Awaiting scan data.",
                     bg=C_CARD, fg=C_MUTED, font=FONT_BODY).pack(anchor="w", padx=16, pady=(4, 16))
            return

        top = max(self.scan_history, key=lambda h: h["risk"]["score"])
        risk = top["risk"]
        tk.Label(self.hp_inner, text="Highest Priority IP", bg=C_CARD, fg=C_TEXT,
                 font=FONT_H1).pack(anchor="w", padx=16, pady=(12, 0))
        row = tk.Frame(self.hp_inner, bg=C_CARD)
        row.pack(fill="x", padx=16, pady=(4, 16))
        scorebox = tk.Frame(row, bg=C_CARD2, width=110, height=110)
        scorebox.pack(side="left", padx=(0, 16))
        scorebox.pack_propagate(False)
        tk.Label(scorebox, text=str(risk["score"]), bg=C_CARD2, fg=C_TEXT,
                 font=("Segoe UI", 28, "bold")).pack(pady=(20, 0))
        tk.Label(scorebox, text="SCORE", bg=C_CARD2, fg=C_MUTED, font=FONT_SMALL).pack()
        right = tk.Frame(row, bg=C_CARD)
        right.pack(side="left", fill="both", expand=True)
        tk.Label(right, text="TOP SUSPICIOUS SOURCE", bg=C_CARD, fg=C_ACCENT,
                 font=FONT_SMALL).pack(anchor="w")
        tk.Label(right, text=top["ip"], bg=C_CARD, fg=C_TEXT,
                 font=("Segoe UI", 16, "bold")).pack(anchor="w")
        reason_txt = "; ".join(risk["reasons"][:3]) if risk["reasons"] else "No abuse indicators found in checked sources."
        tk.Label(right, text=reason_txt, bg=C_CARD, fg=C_MUTED, font=FONT_BODY,
                 wraplength=420, justify="left").pack(anchor="w", pady=(4, 6))
        tk.Label(right, text=f"Risk Level: {risk['level']}   |   Confidence: {risk['confidence']}",
                 bg=C_CARD, fg=C_MUTED, font=FONT_SMALL).pack(anchor="w")

        # Response card
        tk.Label(self.resp_inner, text="Recommended Response", bg=C_CARD, fg=C_TEXT,
                 font=FONT_H1).pack(anchor="w", padx=16, pady=(12, 0))
        rec = self._recommendation(risk["level"])
        tk.Label(self.resp_inner, text=rec, bg=C_CARD, fg=C_MUTED,
                 font=FONT_BODY, wraplength=420, justify="left").pack(anchor="w", padx=16, pady=(4, 16))

    def _recommendation(self, level):
        if level == "CRITICAL":
            return "Block this IP immediately. Investigate logs and isolate affected systems."
        if level == "HIGH":
            return "Check whether the traffic is expected. If the source is unknown or external, monitor closely or consider blocking/rate-limiting."
        if level == "MODERATE":
            return "Monitor traffic from this source and review logs for anomalies."
        if level == "LOW":
            return "No significant risk indicators found in checked sources. Continue normal monitoring."
        return "Insufficient data. Configure API keys for more sources."

    def _render_controls(self):
        for w in self.controls_frame.winfo_children():
            w.destroy()
        tk.Label(self.controls_frame, text="Risk Controls", bg=C_CARD, fg=C_TEXT,
                 font=FONT_H1).pack(anchor="w")
        tk.Label(self.controls_frame, text="Search and prioritize scanned IPs",
                 bg=C_CARD, fg=C_MUTED, font=FONT_SMALL).pack(anchor="w", pady=(0, 8))
        row = tk.Frame(self.controls_frame, bg=C_CARD)
        row.pack(fill="x")
        self.search_var = tk.StringVar()
        ent = tk.Entry(row, textvariable=self.search_var, bg=C_CARD2, fg=C_TEXT,
                       bd=0, insertbackground=C_TEXT, font=FONT_BODY,
                       highlightthickness=1, highlightbackground=C_BORDER)
        ent.pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 8))
        ent.bind("<KeyRelease>", lambda e: self._render_risk_cards())
        tk.Label(row, text="Risk Level", bg=C_CARD, fg=C_MUTED, font=FONT_SMALL).pack(side="left", padx=(0, 4))
        self.level_filter = ttk.Combobox(row, values=["All Levels", "LOW", "MODERATE", "HIGH", "CRITICAL", "UNKNOWN"],
                                         state="readonly", width=14)
        self.level_filter.set("All Levels")
        self.level_filter.pack(side="left", padx=(0, 8))
        self.level_filter.bind("<<ComboboxSelected>>", lambda e: self._render_risk_cards())

    def _render_risk_cards(self):
        for w in self.riskcards_frame.winfo_children():
            w.destroy()
        if not self.scan_history:
            return
        q = self.search_var.get().lower() if hasattr(self, "search_var") else ""
        lvl = self.level_filter.get() if hasattr(self, "level_filter") else "All Levels"
        items = []
        for h in self.scan_history:
            if q and q not in h["ip"].lower():
                continue
            if lvl != "All Levels" and h["risk"]["level"] != lvl:
                continue
            items.append(h)
        for idx, h in enumerate(items[:12]):
            risk = h["risk"]
            f = tk.Frame(self.riskcards_frame, bg=C_BORDER)
            f.grid(row=idx // 3, column=idx % 3, sticky="nsew", padx=4, pady=4)
            self.riskcards_frame.columnconfigure(idx % 3, weight=1)
            inner = tk.Frame(f, bg=C_CARD)
            inner.pack(fill="both", expand=True, padx=1, pady=1)
            head = tk.Frame(inner, bg=C_CARD)
            head.pack(fill="x", padx=12, pady=(10, 2))
            color = {"LOW": C_GREEN, "MODERATE": C_YELLOW, "HIGH": C_ORANGE,
                     "CRITICAL": C_RED, "UNKNOWN": C_MUTED}.get(risk["level"], C_MUTED)
            tk.Label(head, text=risk["level"], bg=color, fg="white",
                     font=("Segoe UI", 8, "bold"), padx=6).pack(side="left")
            tk.Label(head, text=str(risk["score"]), bg=C_CARD, fg=C_TEXT,
                     font=FONT_H2).pack(side="right")
            tk.Label(inner, text=h["ip"], bg=C_CARD, fg=C_TEXT,
                     font=("Segoe UI", 12, "bold")).pack(anchor="w", padx=12)
            reason = "; ".join(risk["reasons"][:2]) if risk["reasons"] else "No abuse indicators in checked sources."
            tk.Label(inner, text=reason, bg=C_CARD, fg=C_MUTED, font=FONT_SMALL,
                     wraplength=300, justify="left").pack(anchor="w", padx=12, pady=(2, 8))

    def _render_details_table(self):
        for w in self.table_card.winfo_children():
            w.destroy()
        tk.Label(self.table_card, text="Risk IP Details", bg=C_CARD, fg=C_TEXT,
                 font=FONT_H1).pack(anchor="w")
        tk.Label(self.table_card, text="Threat score ranking", bg=C_CARD, fg=C_MUTED,
                 font=FONT_SMALL).pack(anchor="w", pady=(0, 6))
        cols = ("ip", "score", "level", "confidence", "reason", "recommendation")
        tree = ttk.Treeview(self.table_card, columns=cols, show="headings", height=6)
        for c, t, w in [("ip", "IP ADDRESS", 140), ("score", "SCORE", 70),
                        ("level", "LEVEL", 90), ("confidence", "CONF.", 80),
                        ("reason", "REASON", 300), ("recommendation", "RECOMMENDATION", 300)]:
            tree.heading(c, text=t)
            tree.column(c, width=w, anchor="w")
        for h in self.scan_history:
            r = h["risk"]
            tree.insert("", "end", values=(
                h["ip"], r["score"], r["level"], r["confidence"],
                "; ".join(r["reasons"][:2]) if r["reasons"] else "No abuse indicators in checked sources.",
                self._recommendation(r["level"])
            ))
        tree.pack(fill="x", pady=4)

    # ---------------- SCAN ----------------
    def _on_scan(self):
        ip_str = self.ip_entry.get().strip()
        ip_obj, err = validate_ip(ip_str)
        if err:
            messagebox.showerror("Invalid IP", err)
            return
        if not self.scan_btn["state"] == "normal":
            return
        self.scan_btn.configure(state="disabled", text="SCANNING...")
        self.progress.start(12)
        self.status_lbl.configure(text="Starting scan...")
        self.cancel_event.clear()

        t = threading.Thread(target=self._scan_worker, args=(str(ip_obj),), daemon=True)
        t.start()

    def _scan_worker(self, ip_str):
        def progress_cb(msg):
            self.q.put(("status", msg))
        try:
            res = run_full_scan(ip_str, self.cfg, progress_cb, self.cancel_event)
            self.q.put(("done", res))
        except Exception as e:
            self.q.put(("error", str(e)))

    def _poll_queue(self):
        try:
            while True:
                kind, payload = self.q.get_nowait()
                if kind == "status":
                    self.status_lbl.configure(text=payload)
                elif kind == "done":
                    self._on_scan_done(payload)
                elif kind == "error":
                    self.progress.stop()
                    self.scan_btn.configure(state="normal", text="▶  SCAN IP")
                    self.status_lbl.configure(text="Scan error")
                    messagebox.showerror("Scan Error", payload)
        except queue.Empty:
            pass
        self.after(120, self._poll_queue)

    def _on_scan_done(self, res):
        self.progress.stop()
        self.scan_btn.configure(state="normal", text="▶  SCAN IP")
        self.scan_results = res
        self.scan_history.insert(0, res)
        self.status_lbl.configure(text=f"Scan complete at {res['timestamp']}")
        self._show_page("dashboard")

    def _on_refresh(self):
        if self.current_page == "dashboard":
            self._show_page("dashboard")

    def _copy_ip(self):
        ip = self.ip_entry.get().strip()
        if ip:
            self.clipboard_clear()
            self.clipboard_append(ip)
            self.status_lbl.configure(text="IP copied to clipboard")

    def _clear_all(self):
        self.ip_entry.delete(0, "end")
        self.scan_history = []
        self.scan_results = None
        self.status_lbl.configure(text="Cleared")
        self._show_page("dashboard")

    # ---------------- OTHER PAGES ----------------
    def _need_results(self):
        if not self.scan_results:
            tk.Label(self.content, text="No scan data yet. Run a scan from Overview first.",
                     bg=C_BG, fg=C_MUTED, font=FONT_H1).pack(pady=40)
            return None
        return self.scan_results

    def _page_ipinfo(self):
        self.title_lbl.configure(text="IP Information")
        res = self._need_results()
        if not res:
            return
        box = self._card(self.content, padx=18, pady=14)
        rows = [
            ("IP Address", res.get("ip")),
            ("Version", "IPv6" if ":" in res.get("ip", "") else "IPv4"),
            ("Timestamp", res.get("timestamp")),
        ]
        ipapi = res.get("ipapi", {})
        if ipapi.get("status") == "ok":
            d = ipapi["data"]
            rows += [
                ("Country / Code", f"{d.get('country')} ({d.get('countryCode')})"),
                ("Region / City", f"{d.get('regionName')} / {d.get('city')}"),
                ("ISP", d.get("isp")),
                ("Organization", d.get("org")),
                ("ASN / AS", d.get("as")),
                ("Time Zone", d.get("timezone")),
                ("Mobile", d.get("mobile")),
                ("Proxy", d.get("proxy")),
                ("Hosting", d.get("hosting")),
            ]
        else:
            rows.append(("ip-api.com", f"Unavailable: {ipapi.get('error')}"))
        rdns = res.get("rdns", {})
        rows.append(("Reverse DNS", rdns.get("ptr") if rdns.get("status") == "ok" else f"Unavailable: {rdns.get('error')}"))
        rdap = res.get("rdap", {})
        if rdap.get("status") == "ok":
            rows += [
                ("RDAP Handle", rdap.get("handle")),
                ("RDAP Name", rdap.get("name")),
                ("RDAP Range", f"{rdap.get('startAddress')} - {rdap.get('endAddress')}"),
            ]
        else:
            rows.append(("RDAP", f"Unavailable: {rdap.get('error')}"))
        for k, v in rows:
            r = tk.Frame(box, bg=C_CARD)
            r.pack(fill="x", pady=3)
            tk.Label(r, text=k, bg=C_CARD, fg=C_MUTED, font=FONT_SMALL, width=20, anchor="w").pack(side="left")
            tk.Label(r, text=str(v), bg=C_CARD, fg=C_TEXT, font=FONT_BODY, anchor="w",
                     wraplength=800, justify="left").pack(side="left", fill="x", expand=True)

    def _page_history(self):
        self.title_lbl.configure(text="IP History")
        res = self._need_results()
        if not res:
            return
        box = self._card(self.content, padx=18, pady=14)
        tk.Label(box, text="Historical Abuse & Usage Records", bg=C_CARD, fg=C_TEXT, font=FONT_H1).pack(anchor="w")
        ab = res.get("abuseipdb", {})
        found = False
        if ab.get("status") == "ok" and ab["data"].get("reports"):
            found = True
            for r in ab["data"]["reports"][:30]:
                row = tk.Frame(box, bg=C_CARD)
                row.pack(fill="x", pady=2)
                cats = r.get("categories") or []
                tk.Label(row, text=f"[{r.get('reportedAt')}]", bg=C_CARD, fg=C_ACCENT,
                         font=FONT_MONO).pack(side="left")
                tk.Label(row, text=f"Categories: {cats}", bg=C_CARD, fg=C_TEXT,
                         font=FONT_SMALL).pack(side="left", padx=10)
                tk.Label(row, text=f"Source: AbuseIPDB  |  Comment: {r.get('comment','')}",
                         bg=C_CARD, fg=C_MUTED, font=FONT_SMALL).pack(side="left", padx=10)
        if not found:
            tk.Label(box, text="Historical records unavailable from checked sources.",
                     bg=C_CARD, fg=C_MUTED, font=FONT_BODY).pack(anchor="w", pady=8)
        # RDAP events
        rdap = res.get("rdap", {})
        if rdap.get("status") == "ok" and rdap.get("events"):
            tk.Label(box, text="RDAP Registration Events", bg=C_CARD, fg=C_TEXT,
                     font=FONT_H2).pack(anchor="w", pady=(12, 4))
            for ev in rdap["events"]:
                tk.Label(box, text=f"{ev.get('action')} — {ev.get('date')}",
                         bg=C_CARD, fg=C_MUTED, font=FONT_SMALL).pack(anchor="w")

    def _page_abuse(self):
        self.title_lbl.configure(text="Abuse Reports")
        res = self._need_results()
        if not res:
            return
        box = self._card(self.content, padx=18, pady=14)
        tk.Label(box, text="AbuseIPDB — Real API Data", bg=C_CARD, fg=C_TEXT, font=FONT_H1).pack(anchor="w")
        ab = res.get("abuseipdb", {})
        if ab.get("status") == "ok":
            d = ab["data"]
            rows = [
                ("Abuse Confidence Score", f"{d.get('abuseConfidenceScore')}%"),
                ("Total Reports", d.get("totalReports")),
                ("Distinct Users", d.get("numDistinctUsers")),
                ("Last Reported", d.get("lastReportedAt")),
                ("Is Tor", d.get("isTor")),
                ("Usage Type", d.get("usageType")),
                ("ISP", d.get("isp")),
                ("Whitelisted", d.get("isWhitelisted")),
            ]
            for k, v in rows:
                tk.Label(box, text=f"{k}: {v}", bg=C_CARD, fg=C_TEXT, font=FONT_BODY).pack(anchor="w", pady=1)
        else:
            tk.Label(box, text=f"Unavailable: {ab.get('error')}", bg=C_CARD, fg=C_RED, font=FONT_BODY).pack(anchor="w", pady=6)

        vt = res.get("virustotal", {})
        tk.Label(box, text="VirusTotal", bg=C_CARD, fg=C_TEXT, font=FONT_H2).pack(anchor="w", pady=(14, 4))
        if vt.get("status") == "ok":
            d = vt["data"]
            tk.Label(box, text=f"Malicious: {d.get('malicious')} | Suspicious: {d.get('suspicious')} | "
                               f"Harmless: {d.get('harmless')} | Undetected: {d.get('undetected')} | "
                               f"Reputation: {d.get('reputation')}",
                     bg=C_CARD, fg=C_TEXT, font=FONT_BODY).pack(anchor="w")
        else:
            tk.Label(box, text=f"Unavailable: {vt.get('error')}", bg=C_CARD, fg=C_MUTED, font=FONT_BODY).pack(anchor="w")

        otx = res.get("otx", {})
        tk.Label(box, text="AlienVault OTX", bg=C_CARD, fg=C_TEXT, font=FONT_H2).pack(anchor="w", pady=(14, 4))
        if otx.get("status") == "ok":
            d = otx["data"]
            tk.Label(box, text=f"Pulse Count: {d.get('pulse_count')}", bg=C_CARD, fg=C_TEXT, font=FONT_BODY).pack(anchor="w")
            for p in d.get("pulses", [])[:10]:
                tk.Label(box, text=f"• {p.get('name')} — {p.get('created')} — tags: {p.get('tags')}",
                         bg=C_CARD, fg=C_MUTED, font=FONT_SMALL, wraplength=900, justify="left").pack(anchor="w")
        else:
            tk.Label(box, text=f"Unavailable: {otx.get('error')}", bg=C_CARD, fg=C_MUTED, font=FONT_BODY).pack(anchor="w")

    def _page_blacklist(self):
        self.title_lbl.configure(text="Blacklist Check")
        res = self._need_results()
        if not res:
            return
        box = self._card(self.content, padx=18, pady=14)
        tk.Label(box, text="DNSBL Results (Real DNS queries)", bg=C_CARD, fg=C_TEXT, font=FONT_H1).pack(anchor="w")
        dns = res.get("dnsbl", {})
        if dns.get("status") == "ok":
            for r in dns["data"]:
                color = {"LISTED": C_RED, "NOT LISTED": C_GREEN, "UNAVAILABLE": C_MUTED}.get(r["status"], C_MUTED)
                row = tk.Frame(box, bg=C_CARD)
                row.pack(fill="x", pady=2)
                tk.Label(row, text=r["name"], bg=C_CARD, fg=C_TEXT, font=FONT_BODY, width=20, anchor="w").pack(side="left")
                tk.Label(row, text=r["status"], bg=C_CARD, fg=color, font=FONT_H2, width=14, anchor="w").pack(side="left")
                tk.Label(row, text=r["detail"], bg=C_CARD, fg=C_MUTED, font=FONT_SMALL).pack(side="left")
        else:
            tk.Label(box, text=f"Unavailable: {dns.get('error')}", bg=C_CARD, fg=C_MUTED, font=FONT_BODY).pack(anchor="w")
        tk.Label(box, text="Note: An unreachable blacklist is never interpreted as clean.",
                 bg=C_CARD, fg=C_MUTED, font=FONT_SMALL).pack(anchor="w", pady=(10, 0))

    def _page_vpn(self):
        self.title_lbl.configure(text="VPN / Proxy / Tor")
        res = self._need_results()
        if not res:
            return
        box = self._card(self.content, padx=18, pady=14)
        tk.Label(box, text="VPN / Proxy / Tor Indicators", bg=C_CARD, fg=C_TEXT, font=FONT_H1).pack(anchor="w")
        ipapi = res.get("ipapi", {})
        if ipapi.get("status") == "ok":
            d = ipapi["data"]
            items = [("Proxy flag (ip-api)", d.get("proxy")),
                     ("Hosting / Datacenter", d.get("hosting")),
                     ("Mobile carrier", d.get("mobile"))]
            for k, v in items:
                tk.Label(box, text=f"{k}: {v}", bg=C_CARD, fg=C_TEXT, font=FONT_BODY).pack(anchor="w", pady=2)
        else:
            tk.Label(box, text=f"ip-api unavailable: {ipapi.get('error')}", bg=C_CARD, fg=C_RED, font=FONT_BODY).pack(anchor="w")
        ab = res.get("abuseipdb", {})
        if ab.get("status") == "ok":
            tk.Label(box, text=f"Tor (AbuseIPDB): {ab['data'].get('isTor')}", bg=C_CARD, fg=C_TEXT, font=FONT_BODY).pack(anchor="w", pady=2)
        gn = res.get("greynoise", {})
        if gn.get("status") == "ok":
            d = gn["data"]
            tk.Label(box, text=f"GreyNoise: noise={d.get('noise')} classification={d.get('classification')} riot={d.get('riot')}",
                     bg=C_CARD, fg=C_TEXT, font=FONT_BODY).pack(anchor="w", pady=2)
        elif gn.get("status") == "unavailable":
            tk.Label(box, text="GreyNoise unavailable (API key missing).", bg=C_CARD, fg=C_MUTED, font=FONT_BODY).pack(anchor="w", pady=2)

    def _page_risk(self):
        self.title_lbl.configure(text="Risk Assessment")
        res = self._need_results()
        if not res:
            return
        risk = res.get("risk", {})
        fr = res.get("freshness", {})
        box = self._card(self.content, padx=18, pady=14)
        tk.Label(box, text=f"Risk Score: {risk.get('score')} / 100 — {risk.get('level')}",
                 bg=C_CARD, fg=C_TEXT, font=FONT_TITLE).pack(anchor="w")
        tk.Label(box, text=f"Confidence: {risk.get('confidence')}", bg=C_CARD, fg=C_MUTED, font=FONT_BODY).pack(anchor="w", pady=(2, 8))
        tk.Label(box, text="Reasons", bg=C_CARD, fg=C_TEXT, font=FONT_H2).pack(anchor="w")
        for r in risk.get("reasons", []) or ["(none recorded)"]:
            tk.Label(box, text=f"• {r}", bg=C_CARD, fg=C_TEXT, font=FONT_BODY).pack(anchor="w")
        tk.Label(box, text="Missing Information", bg=C_CARD, fg=C_TEXT, font=FONT_H2).pack(anchor="w", pady=(10, 0))
        for m in risk.get("missing", []) or ["(none)"]:
            tk.Label(box, text=f"• {m}", bg=C_CARD, fg=C_MUTED, font=FONT_BODY).pack(anchor="w")
        tk.Label(box, text="IP Freshness Assessment", bg=C_CARD, fg=C_TEXT, font=FONT_H2).pack(anchor="w", pady=(14, 4))
        tk.Label(box, text=f"{fr.get('assessment')} — {fr.get('detail')}",
                 bg=C_CARD, fg=C_TEXT, font=FONT_BODY, wraplength=900, justify="left").pack(anchor="w")

    def _page_scanhistory(self):
        self.title_lbl.configure(text="Scan History")
        box = self._card(self.content, padx=18, pady=14)
        tk.Label(box, text="Session Scan History", bg=C_CARD, fg=C_TEXT, font=FONT_H1).pack(anchor="w")
        if not self.scan_history:
            tk.Label(box, text="No scans in this session.", bg=C_CARD, fg=C_MUTED, font=FONT_BODY).pack(anchor="w", pady=10)
            return
        for h in self.scan_history:
            row = tk.Frame(box, bg=C_CARD)
            row.pack(fill="x", pady=2)
            tk.Label(row, text=h["ip"], bg=C_CARD, fg=C_TEXT, font=FONT_MONO_B, width=20, anchor="w").pack(side="left")
            tk.Label(row, text=str(h["risk"]["score"]), bg=C_CARD, fg=C_ACCENT, font=FONT_H2, width=6).pack(side="left")
            tk.Label(row, text=h["risk"]["level"], bg=C_CARD, fg=C_TEXT, font=FONT_BODY, width=12).pack(side="left")
            tk.Label(row, text=h["timestamp"], bg=C_CARD, fg=C_MUTED, font=FONT_SMALL).pack(side="left")

    def _page_settings(self):
        self.title_lbl.configure(text="Settings — API Configuration")
        box = self._card(self.content, padx=18, pady=14)
        tk.Label(box, text="API Keys", bg=C_CARD, fg=C_TEXT, font=FONT_H1).pack(anchor="w")
        tk.Label(box, text="Keys are stored locally in ~/.scitboss_ip_intel_config.json and never included in exports.",
                 bg=C_CARD, fg=C_MUTED, font=FONT_SMALL).pack(anchor="w", pady=(0, 10))

        self.key_vars = {}
        fields = [("abuseipdb_key", "AbuseIPDB API Key"),
                  ("virustotal_key", "VirusTotal API Key"),
                  ("otx_key", "AlienVault OTX API Key"),
                  ("greynoise_key", "GreyNoise API Key")]
        for key, label in fields:
            row = tk.Frame(box, bg=C_CARD)
            row.pack(fill="x", pady=4)
            tk.Label(row, text=label, bg=C_CARD, fg=C_TEXT, font=FONT_BODY, width=24, anchor="w").pack(side="left")
            var = tk.StringVar(value=self.cfg.get(key, ""))
            ent = tk.Entry(row, textvariable=var, bg=C_CARD2, fg=C_TEXT, bd=0,
                           insertbackground=C_TEXT, font=FONT_MONO, show="•",
                           highlightthickness=1, highlightbackground=C_BORDER)
            ent.pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 8))
            show_var = tk.BooleanVar(value=False)
            def toggle(e=ent, sv=show_var):
                sv.set(not sv.get())
                e.configure(show="" if sv.get() else "•")
            tk.Button(row, text="Show/Hide", bg=C_CARD2, fg=C_TEXT, bd=0, padx=8, pady=4,
                      activebackground=C_ACCENT, activeforeground="white", command=toggle).pack(side="left")
            self.key_vars[key] = var

        btnrow = tk.Frame(box, bg=C_CARD)
        btnrow.pack(fill="x", pady=(12, 0))
        tk.Button(btnrow, text="Save Settings", bg=C_ACCENT, fg="white", bd=0,
                  padx=18, pady=8, font=FONT_H2, command=self._save_settings).pack(side="left")
        tk.Button(btnrow, text="Test AbuseIPDB Key", bg=C_CARD2, fg=C_TEXT, bd=0,
                  padx=14, pady=8, command=self._test_abuse_key).pack(side="left", padx=8)
        self.settings_status = tk.Label(btnrow, text="", bg=C_CARD, fg=C_MUTED, font=FONT_SMALL)
        self.settings_status.pack(side="left", padx=10)

    def _save_settings(self):
        for k, v in self.key_vars.items():
            self.cfg[k] = v.get().strip()
        if save_config(self.cfg):
            self.settings_status.configure(text="Settings saved. Changes apply immediately.", fg=C_GREEN)
        else:
            self.settings_status.configure(text="Failed to save settings.", fg=C_RED)

    def _test_abuse_key(self):
        key = self.key_vars.get("abuseipdb_key").get().strip()
        if not key:
            self.settings_status.configure(text="No AbuseIPDB key entered.", fg=C_RED)
            return
        self.settings_status.configure(text="Testing key...", fg=C_MUTED)
        def worker():
            ok, data = http_get_json("https://api.abuseipdb.com/api/v2/check?ipAddress=8.8.8.8&maxAgeInDays=30",
                                     headers={"Key": key, "Accept": "application/json"}, timeout=15)
            def upd(msg, color):
                self.settings_status.configure(text=msg, fg=color)
            if ok and data.get("data"):
                self.after(0, lambda: upd("AbuseIPDB key is VALID.", C_GREEN))
            else:
                self.after(0, lambda: upd(f"AbuseIPDB key check failed: {data}", C_RED))
        threading.Thread(target=worker, daemon=True).start()

    def _page_about(self):
        self.title_lbl.configure(text="About Developer")
        box = self._card(self.content, padx=24, pady=24)
        tk.Label(box, text=APP_NAME, bg=C_CARD, fg=C_TEXT, font=FONT_TITLE).pack(anchor="w")
        tk.Label(box, text=f"Version {APP_VERSION}", bg=C_CARD, fg=C_MUTED, font=FONT_SMALL).pack(anchor="w", pady=(0, 14))
        tk.Label(box, text="DEVELOPED BY", bg=C_CARD, fg=C_MUTED, font=FONT_SMALL).pack(anchor="w")
        tk.Label(box, text=DEV_NAME, bg=C_CARD, fg=C_ACCENT, font=("Segoe UI", 20, "bold")).pack(anchor="w", pady=(0, 14))

        def link(parent, text, url):
            lbl = tk.Label(parent, text=text, bg=C_CARD, fg=C_CYAN, font=FONT_BODY, cursor="hand2")
            lbl.pack(anchor="w", pady=2)
            lbl.bind("<Button-1>", lambda e, u=url: webbrowser.open(u))
        link(box, f"GitHub: {DEV_GITHUB}", DEV_GITHUB)
        for s in DEV_SITES:
            link(box, f"Website: {s}", s)
        tk.Label(box, text="\nPassive public IP intelligence only. No port scanning, no exploitation.",
                 bg=C_CARD, fg=C_MUTED, font=FONT_SMALL).pack(anchor="w", pady=(16, 0))

    # ---------------- EXPORTS ----------------
    def _do_export(self, ext, fn):
        if not self.scan_results:
            messagebox.showinfo("Export", "No scan results to export.")
            return
        path = filedialog.asksaveasfilename(defaultextension=f".{ext}",
                                            filetypes=[(f"{ext.upper()} files", f"*.{ext}")],
                                            initialfile=f"ip_report_{self.scan_results.get('ip','scan')}.{ext}")
        if not path:
            return
        try:
            fn(self.scan_results, path)
            messagebox.showinfo("Export", f"Exported to:\n{path}")
        except Exception as e:
            messagebox.showerror("Export Error", str(e))

    def _export_json(self):
        self._do_export("json", export_json)

    def _export_txt(self):
        self._do_export("txt", export_txt)

    def _export_csv(self):
        self._do_export("csv", export_csv)

    def _export_html(self):
        self._do_export("html", export_html)


# ---------------------------------------------------------------------------
# ENTRY POINT
# ---------------------------------------------------------------------------
def main():
    app = App()
    app.mainloop()


if __name__ == "__main__":
    main()
