# recon/whois.py

import whois

def run_whois(domain):
    """
    Fetch WHOIS information for a domain.
    Returns a dictionary of WHOIS data.
    """
    try:
        w = whois.whois(domain)
        return w
    except Exception as e:
        return f"[!] Error fetching WHOIS: {e}"
