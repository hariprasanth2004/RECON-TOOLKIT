import json
from spiderfoot import SpiderFootEvent, SpiderFootPlugin

class sfp_jsonimport(SpiderFootPlugin):
    meta = {
        'name': "JSON Import (Recon Toolkit)",
        'summary': "Import recon JSON and emit entities.",
        'flags': ['tools'],
        'useCases': ['Footprint', 'Investigate'],
        'categories': ['Passive'],
        'tags': ['OSINT']
    }

    opts = {'source': '', 'verifyssl': True}
    optdescs = {
        'source': "File path or URL to JSON exported by this toolkit.",
        'verifyssl': "Verify SSL when fetching."
    }

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        for k in userOpts: self.opts[k] = userOpts[k]

    def watchedEvents(self): return []
    def producedEvents(self):
        return ["DOMAIN_NAME","INTERNET_NAME","IP_ADDRESS","SSL_CERTIFICATE","WEBSERVER_TECHNOLOGY","RAW_RIR_DATA"]

    def _load_json(self, src):
        if src.startswith("http://") or src.startswith("https://"):
            import requests
            r = requests.get(src, timeout=30, verify=self.opts.get('verifyssl', True))
            r.raise_for_status()
            return r.json()
        with open(src, "r", encoding="utf-8") as f:
            return json.load(f)

    def handleEvent(self, event):
        return None

    def start(self):
        src = self.opts.get('source') or ''
        if not src:
            self.error("No source configured.")
            return
        try:
            data = self._load_json(src)
        except Exception as e:
            self.error(f"Failed to load JSON: {e}")
            return
        self._emit_from_json(data)

    def _emit_from_json(self, data):
        results = data.get("results", [])
        for r in results:
            typ = r.get("type")
            payload = r.get("data", {})
            if typ in ("subdomains","crtsh"):
                for s in payload.get("subdomains", []):
                    self.notifyListeners(SpiderFootEvent("DOMAIN_NAME", s, self.__class__.__name__, None))
            if typ == "whois":
                self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", json.dumps(payload), self.__class__.__name__, None))
            if typ == "shodan":
                for m in payload.get("matches", []):
                    ip = m.get("ip_str") or m.get("ip")
                    if ip:
                        self.notifyListeners(SpiderFootEvent("IP_ADDRESS", str(ip), self.__class__.__name__, None))
                    host = (m.get("hostnames") or [None])[0]
                    if host:
                        self.notifyListeners(SpiderFootEvent("INTERNET_NAME", host, self.__class__.__name__, None))
                    for cpe in (m.get("cpe") or []):
                        self.notifyListeners(SpiderFootEvent("WEBSERVER_TECHNOLOGY", cpe, self.__class__.__name__, None))
                    cert = (m.get("ssl") or {}).get("cert", {})
                    subj = (cert.get("subject") or {}).get("CN")
                    if subj:
                        self.notifyListeners(SpiderFootEvent("SSL_CERTIFICATE", subj, self.__class__.__name__, None))
            if typ == "target_profile":
                for t in payload.get("tech_stack", []):
                    self.notifyListeners(SpiderFootEvent("WEBSERVER_TECHNOLOGY", t, self.__class__.__name__, None))
                for ip in payload.get("ip_range", []):
                    self.notifyListeners(SpiderFootEvent("IP_ADDRESS", str(ip), self.__class__.__name__, None))
