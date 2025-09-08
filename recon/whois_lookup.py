
def run_whois(domain: str):
    try:
        import whois
        data=whois.whois(domain)
        res={}
        for k,v in data.items():
            if isinstance(v,(list,set,tuple)): v=list(v)
            res[k]=v
        return res
    except Exception:
        return {"error":"python-whois not available; install 'python-whois'."}
