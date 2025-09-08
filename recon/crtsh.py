
import requests
def fetch_crtsh_subdomains(domain: str):
    try:
        url=f"https://crt.sh/?q=%25.{domain}&output=json"
        r=requests.get(url, timeout=30)
        if r.status_code!=200: return []
        seen=set()
        for row in r.json():
            name=row.get("name_value","")
            for part in name.splitlines():
                part=part.strip().lower().replace("*.","")
                if part.endswith("." + domain) or part==domain:
                    seen.add(part)
        return sorted(seen)
    except Exception:
        return []
