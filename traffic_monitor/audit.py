"""
Задание 1.2: журнал аудита для соответствия стандартам (ISO 27001 — ведение журналов,
152-ФЗ, PCI DSS — отслеживание и защита журналов).

Журнал — append-only файл JSON Lines. Каждая запись содержит SHA-256 хэш, связанный
с хэшем предыдущей записи (цепочка), поэтому любое изменение/удаление записи
обнаруживается методом verify().
"""
import hashlib
import json
import os
from datetime import datetime, timezone


class AuditLog:
    GENESIS = "0" * 64

    def __init__(self, path="logs/audit.jsonl"):
        self.path = path
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self._last_hash = self._read_last_hash()

    @staticmethod
    def _digest(prev_hash, entry):
        payload = prev_hash + json.dumps(entry, sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def _read_last_hash(self):
        if not os.path.exists(self.path):
            return self.GENESIS
        last = self.GENESIS
        with open(self.path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    last = json.loads(line)["hash"]
        return last

    def record(self, actor, action, details=None, severity="INFO"):
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "actor": actor,
            "action": action,
            "severity": severity,
            "details": json.loads(json.dumps(details or {}, default=str, ensure_ascii=False)),
            "prev_hash": self._last_hash,
        }
        entry["hash"] = self._digest(self._last_hash, {k: v for k, v in entry.items() if k != "hash"})
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        self._last_hash = entry["hash"]
        return entry

    def verify(self):
        """Возвращает (True, число_записей) или (False, номер_повреждённой_записи)."""
        prev, n = self.GENESIS, 0
        if not os.path.exists(self.path):
            return True, 0
        with open(self.path, encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                n += 1
                entry = json.loads(line)
                stored = entry.pop("hash")
                if entry["prev_hash"] != prev or self._digest(prev, entry) != stored:
                    return False, n
                prev = stored
        return True, n
