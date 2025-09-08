
def build_target_profile(target, results):
    ips=set(); tech=set(); cves=set()
    for r in results:
        if r["type"]=="shodan":
            for m in r["data"].get("matches", []):
                ip=m.get("ip_str") or m.get("ip")
                if ip: ips.add(str(ip))
                for c in (m.get("cpe") or []): tech.add(c)
                if m.get("product"): tech.add(m["product"])
                if m.get("org"): tech.add(m["org"])
                cert=((m.get("ssl") or {}).get("cert") or {})
                subj=(cert.get("subject") or {}).get("CN")
                if subj: tech.add("TLS-CN:"+subj)
    return {"ip_range": sorted(ips), "tech_stack": sorted(tech), "cve_ids": sorted(cves)}
