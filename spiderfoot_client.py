import requests
import time

SPIDERFOOT_URL = "http://127.0.0.1:5001"
API_KEY = ""   # optional if you enable API key in SpiderFoot

def start_scan(target, scan_name="flask_scan", modules="*"):
    url = f"{SPIDERFOOT_URL}/api/v1/scan/new"
    payload = {
        "scan_target": target,
        "scan_name": scan_name,
        "modules": modules,
        "options": {}
    }
    headers = {"Content-Type": "application/json"}
    if API_KEY:
        headers["x-api-key"] = API_KEY
    resp = requests.post(url, json=payload, headers=headers)
    return resp.json()

def get_scan_status(scan_id):
    url = f"{SPIDERFOOT_URL}/api/v1/scan/{scan_id}/status"
    resp = requests.get(url)
    return resp.json()

def get_scan_results(scan_id):
    url = f"{SPIDERFOOT_URL}/api/v1/scan/{scan_id}/data"
    resp = requests.get(url)
    return resp.json()
