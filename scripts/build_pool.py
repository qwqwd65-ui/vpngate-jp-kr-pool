#!/usr/bin/env python3
"""Build a Mihomo proxy-provider pool of VPN Gate JP/KR residential nodes.

TCP-only, public-vpn segment excluded, ip-api hosting=true nodes are spares
only. Output contains no private credentials (VPN Gate public account).
Run by GitHub Actions every 3 hours; exits non-zero without touching the
previous pool file when the source list cannot be fetched or is empty.
"""
import argparse, base64, csv, hashlib, io, json, os, re, sys
import urllib.request

OFFICIAL = "https://www.vpngate.net/api/iphone/"
MIRROR_INDEX = "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/latest.json"
COUNTRIES = ("JP", "KR")
TOP_N = 12
CANDIDATES = 18
TOKEN_RE = re.compile(r"^[A-Za-z0-9._:-]+$")


def fetch(url, timeout=60):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def fetch_csv():
    try:
        return fetch(OFFICIAL).decode("utf-8", errors="replace")
    except Exception as e:
        print("official fetch failed (%s); trying mirror" % e, file=sys.stderr)
    index = json.loads(fetch(MIRROR_INDEX, 30))
    commit = index["data_commit"]
    raw = fetch("https://raw.githubusercontent.com/GeorgeXie2333/"
                "vpngate-list-mirror/%s/data/vpngate.csv" % commit)
    digest = hashlib.sha256(raw).hexdigest()
    expected = index["files"]["data/vpngate.csv"]["sha256"]
    if digest != expected:
        raise RuntimeError("mirror csv sha256 mismatch")
    return raw.decode("utf-8", errors="replace")


def parse_ovpn(b64):
    cfg = base64.b64decode(b64).decode("utf-8", errors="replace")

    def block(tag):
        m = re.search(r"<%s>\s*(.*?)\s*</%s>" % (tag, tag), cfg, re.S)
        return m.group(1).strip() if m else None

    remote = re.search(r"^remote\s+(\S+)\s+(\d+)", cfg, re.M)
    proto = re.search(r"^proto\s+(\w+)", cfg, re.M)
    cipher = re.search(r"^cipher\s+(\S+)", cfg, re.M)
    auth = re.search(r"^auth\s+(\S+)", cfg, re.M)
    return {
        "server": remote.group(1) if remote else None,
        "port": int(remote.group(2)) if remote else 1194,
        "proto": (proto.group(1).lower() if proto else "tcp"),
        "cipher": cipher.group(1) if cipher else "AES-128-CBC",
        "auth": auth.group(1).upper() if auth else "SHA1",
        "ca": block("ca"), "cert": block("cert"), "key": block("key"),
    }


def rows_for(raw, country):
    lines = [l for l in raw.splitlines() if l and not l.startswith("*")]
    lines = [l[1:] if l.startswith("#") else l for l in lines]
    out, seen = [], set()
    for r in csv.DictReader(io.StringIO("\n".join(lines))):
        if r.get("CountryShort") != country:
            continue
        if str(r.get("HostName", "")).startswith("public-vpn"):
            continue
        if r.get("IP") in seen:
            continue
        try:
            score = int(r["Score"])
            ovpn = parse_ovpn(r["OpenVPN_ConfigData_Base64"])
        except Exception:
            continue
        if ovpn["proto"] == "udp" or not ovpn["server"] or not ovpn["ca"]:
            continue
        if not all(TOKEN_RE.match(str(ovpn[k])) for k in ("server", "cipher", "auth")):
            continue
        seen.add(r["IP"])
        out.append((score, r, ovpn))
    out.sort(key=lambda x: -x[0])
    return out[:CANDIDATES]


def ip_check(ips):
    verdicts = {ip: None for ip in ips}
    try:
        body = json.dumps([{"query": ip} for ip in ips]).encode()
        req = urllib.request.Request(
            "http://ip-api.com/batch?fields=query,status,proxy,hosting",
            data=body, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=25) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        for item in data:
            if item.get("status") == "success" and item.get("query") in verdicts:
                verdicts[item["query"]] = {
                    "proxy": bool(item.get("proxy")),
                    "hosting": bool(item.get("hosting"))}
    except Exception as e:
        print("ip-api check failed (%s); ranking by score" % e, file=sys.stderr)
    return verdicts


def clean(s, limit=24):
    s = re.sub(r"[^A-Za-z0-9._-]", "-", str(s or ""))
    return re.sub(r"-{2,}", "-", s).strip("-._")[:limit].strip("-._") or "node"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", default=None, help="local snapshot instead of fetching")
    ap.add_argument("--out", default="pool-provider.yaml")
    args = ap.parse_args()
    raw = (open(args.csv, errors="replace").read() if args.csv else fetch_csv())

    pools = {cc: rows_for(raw, cc) for cc in COUNTRIES}
    verdicts = ip_check([r["IP"] for cc in COUNTRIES for _, r, _ in pools[cc]])

    def tier(item):
        v = verdicts.get(item[1]["IP"])
        if v is None:
            return 2
        if v["hosting"]:
            return 3
        return 1 if v["proxy"] else 0

    proxies = []
    for cc in COUNTRIES:
        ordered = sorted(pools[cc], key=lambda x: (tier(x), -x[0]))
        main_pool = [x for x in ordered if tier(x) < 3][:TOP_N]
        if len(main_pool) < 3:
            main_pool += [x for x in ordered if tier(x) == 3][:3 - len(main_pool)]
        print(cc, len(main_pool), "nodes", file=sys.stderr)
        if not main_pool:
            print("ERROR: empty %s pool; keeping previous file" % cc, file=sys.stderr)
            return 1
        for i, (score, r, o) in enumerate(main_pool, 1):
            suffix = hashlib.sha1(("%s|%s" % (r["IP"], r["HostName"])).encode()).hexdigest()[:4]
            name = "%s-%02d-%s-%s" % (cc, i, clean(r["HostName"]), suffix)
            node = {"name": name, "type": "openvpn", "server": o["server"],
                    "port": o["port"], "proto": o["proto"], "udp": False,
                    "handshake-timeout": 30, "ping": 10, "ping-restart": 120,
                    "cipher": o["cipher"], "data-ciphers": [o["cipher"]],
                    "data-ciphers-fallback": o["cipher"], "auth": o["auth"],
                    "comp-lzo": "no", "ca": o["ca"]}
            if o["cert"]:
                node["cert"] = o["cert"]
            if o["key"]:
                node["key"] = o["key"]
            proxies.append(node)

    import yaml
    tmp = args.out + ".tmp"
    with open(tmp, "w") as f:
        f.write("# VPN Gate JP+KR pool (TCP-only, non public-vpn). "
                "No private credentials inside.\n")
        yaml.safe_dump({"proxies": proxies}, f, allow_unicode=True,
                       sort_keys=False, width=1000)
    os.replace(tmp, args.out)
    print("wrote", len(proxies), "nodes to", args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
