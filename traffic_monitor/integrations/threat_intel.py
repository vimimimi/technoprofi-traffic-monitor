"""
Задание 3 (в): интеграция с базами данных угроз MISP и AlienVault OTX.
Внешние IP-адреса из трафика проверяются по репутационным базам; совпадение
оформляется как нарушение THREAT_INTEL_MATCH.

OTX:  OTX_API_KEY
MISP: MISP_URL, MISP_API_KEY
"""
import os
from datetime import datetime

import requests


class OTXClient:
    name = "OTX"

    def __init__(self, api_key):
        self.headers = {"X-OTX-API-KEY": api_key}

    def check_ip(self, ip):
        r = requests.get(f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general",
                         headers=self.headers, timeout=10)
        r.raise_for_status()
        pulses = r.json().get("pulse_info", {}).get("count", 0)
        return {"source": self.name, "ip": ip, "malicious": pulses > 0, "details": f"pulses: {pulses}"}


class MISPClient:
    name = "MISP"

    def __init__(self, url, api_key, verify_ssl=True):
        self.url, self.verify = url.rstrip("/"), verify_ssl
        self.headers = {"Authorization": api_key, "Accept": "application/json",
                        "Content-Type": "application/json"}

    def check_ip(self, ip):
        r = requests.post(f"{self.url}/attributes/restSearch", headers=self.headers, timeout=15,
                          verify=self.verify, json={"returnFormat": "json", "value": ip, "limit": 5})
        r.raise_for_status()
        attrs = r.json().get("response", {}).get("Attribute", [])
        return {"source": self.name, "ip": ip, "malicious": len(attrs) > 0,
                "details": f"совпадений в MISP: {len(attrs)}"}


class ThreatIntel:
    def __init__(self, clients=None, audit=None):
        self.clients, self.audit = clients if clients is not None else self._from_env(), audit

    @staticmethod
    def _from_env():
        clients = []
        if os.getenv("OTX_API_KEY"):
            clients.append(OTXClient(os.environ["OTX_API_KEY"]))
        if os.getenv("MISP_URL") and os.getenv("MISP_API_KEY"):
            clients.append(MISPClient(os.environ["MISP_URL"], os.environ["MISP_API_KEY"]))
        return clients

    @property
    def configured(self):
        return bool(self.clients)

    def check_ips(self, ips):
        """Возвращает список нарушений THREAT_INTEL_MATCH для IP, найденных в базах угроз."""
        violations = []
        for ip in ips:
            for c in self.clients:
                try:
                    res = c.check_ip(ip)
                except requests.RequestException as e:
                    if self.audit:
                        self.audit.record("threat_intel", f"{c.name}_ERROR", {"ip": ip, "error": str(e)}, "MEDIUM")
                    continue
                if res["malicious"]:
                    violations.append({
                        "type": "THREAT_INTEL_MATCH", "timestamp": datetime.now(), "source": ip,
                        "details": f"IP найден в {res['source']} ({res['details']})", "severity": "HIGH"})
                    if self.audit:
                        self.audit.record("threat_intel", "MALICIOUS_IP", res, "HIGH")
        return violations
