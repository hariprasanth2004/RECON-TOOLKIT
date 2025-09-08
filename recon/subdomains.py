# recon/subdomains.py
import requests
from bs4 import BeautifulSoup

def fetch_crtsh_subdomains(domain):
    """
    Fetch subdomains from crt.sh for a given domain
    """
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    subdomains = set()
    try:
        response = requests.get(url, timeout=10)
        if response.status_code == 200:
            data = response.json()
            for entry in data:
                name = entry.get('name_value')
                if name:
                    # crt.sh sometimes returns multiple names separated by \n
                    for n in name.split("\n"):
                        subdomains.add(n.strip())
    except Exception as e:
        print(f"[!] Error fetching from crt.sh: {e}")
    return list(subdomains)


def find_subdomains(domain, wordlist=None):
    """
    Simple brute-force subdomain finder using a wordlist
    """
    import socket
    if wordlist is None:
        # default common subdomains
        wordlist = ["www", "mail", "ftp", "dev", "test"]

    found_subdomains = []
    for sub in wordlist:
        fqdn = f"{sub}.{domain}"
        try:
            socket.gethostbyname(fqdn)
            found_subdomains.append(fqdn)
        except socket.gaierror:
            continue  # subdomain does not exist
    return found_subdomains
