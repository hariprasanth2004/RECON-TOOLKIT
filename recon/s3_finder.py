
import re, requests
def guess_buckets(domain):
    names=set(); base=domain.replace(".","-")
    for prefix in ["","assets","static","media","cdn","backup","logs"]:
        for mid in ["","-prod","-dev","-staging"]:
            names.add(f"{prefix}{mid}.{domain}".strip("."))
            names.add(f"{prefix}{mid}-{base}")
            names.add(f"{domain}{mid}")
    return sorted({re.sub(r"[^a-z0-9-.]","-", n.lower()).strip("-") for n in names})

def check_public_bucket(bucket):
    for endpoint in [f"https://{bucket}.s3.amazonaws.com/", f"https://s3.amazonaws.com/{bucket}/"]:
        try:
            r=requests.get(endpoint, timeout=10)
            if r.status_code in (200,403): return True, endpoint, r.status_code
        except Exception: pass
    return False, None, None

def find_public_s3_buckets(domain, previous_results=None):
    hits=[]
    for b in guess_buckets(domain):
        ok,url,code=check_public_bucket(b)
        if ok: hits.append({"bucket":b,"endpoint":url,"http_status":code})
    return {"items": hits}
