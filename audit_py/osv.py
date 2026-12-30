"""Asks api.osv.dev about one package version, with a small saved sample as fallback."""
import json
import urllib.request
from pathlib import Path

URL = "https://api.osv.dev/v1/query"
SAMPLE = json.loads((Path(__file__).parent / "data" / "osv_sample.json").read_text(encoding="utf-8"))


class Client:
    def __init__(self, offline=False, urlopen=urllib.request.urlopen):
        self.offline = offline
        self.urlopen = urlopen

    def lookup(self, name, version):
        """Returns (advisories, source). Advisories is None when nobody could answer."""
        if not self.offline:
            try:
                return self.fetch(name, version), "live"
            except (OSError, ValueError):  # no network, timeout, HTTP error or broken JSON
                pass
        saved = SAMPLE["packages"].get(f"{name}=={version}")
        return saved, "not checked" if saved is None else "sample"

    def fetch(self, name, version):
        query = {"package": {"name": name, "ecosystem": "PyPI"}, "version": version}
        advisories = []
        while True:
            request = urllib.request.Request(URL, json.dumps(query).encode(), {"Content-Type": "application/json"})
            with self.urlopen(request, timeout=10) as response:
                page = json.load(response)
            advisories += page.get("vulns", [])
            if not page.get("next_page_token"):
                return advisories
            query["page_token"] = page["next_page_token"]
