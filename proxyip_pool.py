"""全自动家宽 ProxyIP 落地池：公开池抓取 -> ASN 筛选 -> 实拨验真 -> 输出面板行。

机制（2026-12-16 @404jsh 文章 + cmliu edgetunnel 原生支持）：
公共 ProxyIP 池里绝大多数落地机是机房，极少数归属消费级运营商网段。
筛出香港 HKT、台湾中华电信、美国 AT&T 等家宽落地，钉进 edgetunnel 后，
目标网站套 Cloudflare 时流量经落地机出去，对方看到的是家宽出口 IP。
非 CF 目标不走落地出口，这不是通用家宽代理。

数据流（全部在 Runner 里自动跑）：
抓取：zip.cm.edu.kg/all.txt（cmliu 公开池，按 #HK/#TW/#US 标签取候选）
+ ProxyIP.{HK,US}.CMLiussss.net 的 DNS A 记录
筛选：ip-api batch 查 ASN/ISP/hosting/proxy，只留目标国家消费级运营商
（白名单制：org 名不在家宽运营商名单里一律不要，hosting 标记只作参考）
验真：直拨落地机 IP:port，SNI=www.cloudflare.com 请求 /cdn-cgi/trace，
trace 返回的 ip= 就是 CF 看到的出口；出口=落地机本身或同运营商同国家才算通。
直拨不通时退 cmliu 检测接口 check.proxyip.cmliussss.net 复核。
输出：residential_proxyip.txt，每行一条面板优选行，格式 落地IP:port#香港-家宽-P01
面板自定义优选加这一行 URL 即可（proxyip=true 让每条节点自带落地路径）：
https://raw.githubusercontent.com/evenbsies/ip-collector/main/residential_proxyip.txt?proxyip=true
另出 residential_proxyip.json 存每条的验真证据（出口 IP/国家/ISP/延迟/方法）。

安全熔断：验真总数 < 3 时不覆盖旧文件（防接口抖动把池子清空）。
本地干跑：PROXYIP_POOL_DRY=1 python3 proxyip_pool.py 只筛不验不写。
"""
import json
import os
import re
import socket
import ssl
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

POOL_URL = "https://zip.cm.edu.kg/all.txt"
DNS_POOLS = {"ProxyIP.HK.CMLiussss.net": "HK", "ProxyIP.US.CMLiussss.net": "US"}
TARGET_TAGS = {"HK", "TW", "US"}
RES_ISP_KEYS = {
    "HK": ["HKT", "PCCW", "HKBN", "Hong Kong Broadband", "SmarTone", "Hutchison", "i-Cable", "CSL"],
    "TW": ["Chunghwa", "HiNet", "FarEasTone", "Taiwan Mobile", "APTG", "Asia Pacific Telecom", "Taiwan Fixed Network", "Seednet"],
    "US": ["AT&T", "Comcast", "Charter", "Spectrum", "Cox Communications", "Verizon", "Frontier", "CenturyLink", "Cablevision", "Optimum", "Altice", "Mediacom", "Windstream", "RCN", "Astound", "Sparklight", "Armstrong", "Breezeline", "Shentel", "TDS Telecom", "altafiber", "Cincinnati Bell", "Hawaiian Telcom"],
}
BLOCKED_KEYWORDS = ["hosting", "datacenter", "data center", "cloud", "server", "vps", "digitalocean", "linode", "vultr", "amazon", "aws", "microsoft", "alibaba", "tencent", "oracle", "ovh", "leaseweb", "m247", "cogent", "akile", "vmiss", "performive", "datacamp", "packetexchange"]
GROUP_ZH = {"HK": "香港-家宽", "TW": "台湾-家宽", "US": "美国-家宽"}
ATT_ZH = "美国-ATT"
MAX_PER_GROUP = 8
MAX_LATENCY_MS = 10000
FUSE_MIN = 3
OUTPUT_TXT = "residential_proxyip.txt"
OUTPUT_JSON = "residential_proxyip.json"
CHECK_API = "https://check.proxyip.cmliussss.net/check?proxyip="
LINE_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})#([A-Z]{2})\s*$")


def http_get(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="ignore")


def fetch_candidates():
    out = {}
    try:
        txt = http_get(POOL_URL)
        for line in txt.splitlines():
            m = LINE_RE.match(line.strip().upper())
            if m and m.group(3) in TARGET_TAGS:
                out[(m.group(1), int(m.group(2)))] = m.group(3)
        print(f"[公开池] {POOL_URL} 取到 HK/TW/US 候选 {len(out)} 条")
    except Exception as e:
        print(f"[公开池] 抓取失败: {e}")
    for host, tag in DNS_POOLS.items():
        try:
            for info in socket.getaddrinfo(host, 443, socket.AF_INET):
                out.setdefault((info[4][0], 443), tag)
        except Exception as e:
            print(f"[DNS池] {host} 解析失败: {e}")
    print(f"聚合候选: {len(out)} 条")
    return out


def ip_api_batch(ips):
    out = {}
    fields = "query,status,countryCode,city,isp,org,as,hosting,proxy"
    for i in range(0, len(ips), 100):
        batch = ips[i:i + 100]
        req = urllib.request.Request(f"http://ip-api.com/batch?fields={fields}", data=json.dumps(batch).encode(), headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                for r in json.loads(resp.read().decode()):
                    if r.get("status") == "success":
                        out[r["query"]] = r
        except Exception as e:
            print(f"[ip-api] batch {i} 失败: {e}")
            time.sleep(5)
    return out


def screen(cands):
    ips = sorted({ip for ip, _ in cands})
    lookups = ip_api_batch(ips)
    print(f"[ip-api] 查到 {len(lookups)}/{len(ips)} 个 IP")
    kept = []
    for (ip, port), tag in sorted(cands.items()):
        info = lookups.get(ip)
        if not info:
            continue
        if (info.get("countryCode") or "").upper() != tag:
            continue
        if info.get("hosting") or info.get("proxy"):
            continue
        org_full = f"{info.get('isp','')} {info.get('org','')} {info.get('as','')}"
        low = org_full.lower()
        if any(kw in low for kw in BLOCKED_KEYWORDS):
            continue
        hit = next((k for k in RES_ISP_KEYS[tag] if k.lower() in low), None)
        if not hit:
            continue
        kept.append({"ip": ip, "port": port, "tag": tag, "isp": info.get("isp", ""), "org": info.get("org", ""), "as": info.get("as", ""), "city": info.get("city", ""), "isp_key": hit})
        print(f"  [筛出] {tag} {ip}:{port} {info.get('as','')} | {info.get('isp','')}")
    print(f"ASN 筛选后: {len(kept)} 条")
    return kept


def dial_trace(ip, port, timeout=10):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((ip, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname="www.cloudflare.com") as tls:
            tls.settimeout(timeout)
            tls.sendall(b"GET /cdn-cgi/trace HTTP/1.0\r\nHost: www.cloudflare.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n")
            data = b""
            while len(data) < 8192:
                chunk = tls.recv(4096)
                if not chunk:
                    break
                data += chunk
                if b"\r\n\r\n" in data and b"loc=" in data:
                    break
    text = data.decode("utf-8", errors="ignore")
    m_ip = re.search(r"^ip=(\S+)", text, re.M)
    m_loc = re.search(r"^loc=(\S+)", text, re.M)
    if not m_ip:
        raise IOError(f"trace 无 ip 字段: {text[:200]!r}")
    return m_ip.group(1), (m_loc.group(1) if m_loc else "")


def check_api(ip, port, timeout=40):
    d = json.loads(http_get(f"{CHECK_API}{ip}:{port}", timeout=timeout))
    if not d.get("success"):
        raise IOError(f"check success=false: {str(d)[:200]}")
    exit_info = ((d.get("probe_results") or {}).get("ipv4") or {}).get("exit") or {}
    exit_ip = exit_info.get("ip") or exit_info.get("ipv4") or ""
    country = (exit_info.get("country") or exit_info.get("countryCode") or "").upper()
    return exit_ip, country


def verify_one(cand):
    ip, port, tag = cand["ip"], cand["port"], cand["tag"]
    start = time.time()
    errors = []
    for method, fn in (("trace", dial_trace), ("check_api", check_api)):
        try:
            exit_ip, loc = fn(ip, port)
            latency = int((time.time() - start) * 1000)
            if loc and loc != tag:
                errors.append(f"{method}: 出口国家 {loc} != {tag}")
                continue
            if exit_ip and exit_ip != ip:
                look = ip_api_batch([exit_ip]).get(exit_ip, {})
                org_full = f"{look.get('isp','')} {look.get('org','')} {look.get('as','')}".lower()
                if look.get("hosting") or not any(k.lower() in org_full for k in RES_ISP_KEYS[tag]):
                    errors.append(f"{method}: 出口 {exit_ip} 非 {tag} 家宽 ({look.get('isp','?')})")
                    continue
                cand = {**cand, "exit_isp": look.get("isp", ""), "exit_as": look.get("as", "")}
            return {**cand, "exit_ip": exit_ip or ip, "exit_loc": loc or tag, "latency_ms": latency, "method": method, "verified": True}
        except Exception as e:
            errors.append(f"{method}: {e}")
    print(f"  [未通] {tag} {ip}:{port} {' | '.join(errors)[:220]}")
    return {**cand, "verified": False, "errors": errors}


def main():
    print("=== 家宽 ProxyIP 落地池：抓取 -> ASN 筛选 -> 实拨验真 ===")
    cands = fetch_candidates()
    screened = screen(cands)
    if os.environ.get("PROXYIP_POOL_DRY"):
        print("[干跑] 只筛不验不写，结束。")
        return
    with ThreadPoolExecutor(max_workers=16) as pool:
        results = list(pool.map(verify_one, screened))
    verified = [r for r in results if r["verified"] and r["latency_ms"] <= MAX_LATENCY_MS]
    for r in verified:
        print(f"  [+] 验通 {r['tag']} {r['ip']}:{r['port']} 出口 {r['exit_ip']} ({r['exit_loc']}, {r['latency_ms']}ms, {r['method']}) {r['isp']}")
    print(f"验真通过: {len(verified)}/{len(screened)} 条")
    if len(verified) < FUSE_MIN:
        print(f"【安全熔断】验真少于 {FUSE_MIN} 条，放弃写入，保留旧文件。")
        return
    verified.sort(key=lambda x: x["latency_ms"])
    per_group, lines, report = {}, [], []
    for r in verified:
        group = ATT_ZH if r["isp_key"] == "AT&T" else GROUP_ZH[r["tag"]]
        n = per_group.get(group, 0)
        if n >= MAX_PER_GROUP:
            continue
        per_group[group] = n + 1
        name = f"{group}-P{per_group[group]:02d}"
        lines.append(f"{r['ip']}:{r['port']}#{name}")
        report.append({**r, "name": name})
    order = {"香港": 0, "台湾": 1, "美国": 2}
    paired = sorted(zip(lines, report), key=lambda p: order.get(p[1]["name"][:2], 9))
    lines = [p[0] for p in paired]
    report = [p[1] for p in paired]
    with open(OUTPUT_TXT, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    with open(OUTPUT_JSON, "w", encoding="utf-8") as f:
        json.dump({"updated_at": datetime.now(timezone.utc).isoformat(), "verified": report}, f, ensure_ascii=False, indent=2)
    print(f"写入 {OUTPUT_TXT}: {len(lines)} 行；{OUTPUT_JSON} 存验真证据。")


if __name__ == "__main__":
    main()
