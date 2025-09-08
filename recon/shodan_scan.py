
import os
from dotenv import load_dotenv
load_dotenv()

def shodan_scan_host(target: str):
    key=os.getenv("SHODAN_API_KEY")
    if not key: return {"error":"Set SHODAN_API_KEY in .env"}
    import shodan
    api=shodan.Shodan(key)
    try:
        data=api.host(target)
        matches=[]
        for item in data.get("data", []):
            item["ip_str"]=data.get("ip_str")
            matches.append(item)
        data["matches"]=matches
        return data
    except Exception:
        return api.search(f"hostname:{target}", limit=100)
