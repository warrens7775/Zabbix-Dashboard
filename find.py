import requests
import urllib3
import os

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

URL = os.getenv("GRAFANA_WEST2_URL", "https://in-west2.controlcloud.app:8888/grafana") + "/api/datasources"
TOKEN = os.getenv("GRAFANA_WEST2_TOKEN") or os.getenv("W2_KEY", "")
KEY = TOKEN if TOKEN.lower().startswith("bearer ") else f"Bearer {TOKEN}"

try:
    if not TOKEN:
        raise RuntimeError("Set GRAFANA_WEST2_TOKEN before running this helper.")
    r = requests.get(URL, headers={"Authorization": KEY}, verify=False, timeout=10)
    sources = r.json()
    print("\n--- AVAILABLE DATASOURCES ---")
    for ds in sources:
        print(f"ID: {ds['id']} | Name: {ds['name']} | Type: {ds['type']}")
except Exception as e:
    print(f"Error: {e}")
