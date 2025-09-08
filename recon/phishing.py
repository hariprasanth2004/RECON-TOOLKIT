
def find_phishing_vectors(domain, previous_results=None):
    subs=set()
    if previous_results:
        for r in previous_results:
            if r["type"] in ("subdomains","crtsh"):
                subs.update(r["data"].get("subdomains", []))
    keywords=("mail","webmail","autodiscover","login","signin","portal","cpanel","cpcontacts","cpcalendars")
    suspects=sorted([s for s in subs if any(k in s for k in keywords)])
    return {"items": suspects}
