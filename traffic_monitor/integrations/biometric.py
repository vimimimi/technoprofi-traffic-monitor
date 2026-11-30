"""
Задание 3 (a): интеграция с системой биометрической аутентификации.

Доступ к защищаемым ресурсам (например, финансовым документам) разрешается только после
успешной биометрической проверки. Результат каждой проверки пишется в журнал аудита,
отказы формируются как нарушения политики (BIOMETRIC_DENIED).

Провайдеры:
  RestBiometricProvider — обращение к REST API реальной биометрической системы
                          (BIOMETRIC_API_URL, BIOMETRIC_API_TOKEN);
  MockBiometricProvider — демонстрационный, для работы без внешней системы.
"""
import base64
import hashlib
import os
from abc import ABC, abstractmethod
from datetime import datetime

import requests


class BiometricProvider(ABC):
    @abstractmethod
    def verify(self, user_id: str, sample: bytes) -> bool: ...


class MockBiometricProvider(BiometricProvider):
    """Хранит хэши эталонов (только для демонстрации)."""

    def __init__(self):
        self._templates = {}

    def enroll(self, user_id, sample: bytes):
        self._templates[user_id] = hashlib.sha256(sample).hexdigest()

    def verify(self, user_id, sample: bytes) -> bool:
        return self._templates.get(user_id) == hashlib.sha256(sample).hexdigest()


class RestBiometricProvider(BiometricProvider):
    """Ожидаемый контракт: POST {url}/verify {"user_id","sample"(base64)} -> {"match": bool, "score": float}."""

    def __init__(self, url, token=None, min_score=0.9):
        self.url, self.token, self.min_score = url.rstrip("/"), token, min_score

    def verify(self, user_id, sample: bytes) -> bool:
        headers = {"Authorization": f"Bearer {self.token}"} if self.token else {}
        r = requests.post(f"{self.url}/verify", headers=headers, timeout=10,
                          json={"user_id": user_id, "sample": base64.b64encode(sample).decode()})
        r.raise_for_status()
        data = r.json()
        return bool(data.get("match")) and float(data.get("score", 1.0)) >= self.min_score


def provider_from_env():
    url = os.getenv("BIOMETRIC_API_URL")
    return RestBiometricProvider(url, os.getenv("BIOMETRIC_API_TOKEN")) if url else MockBiometricProvider()


class BiometricAccessGate:
    def __init__(self, provider: BiometricProvider, audit=None,
                 protected_resources=("finance_docs", "hr_personal_data")):
        self.provider, self.audit = provider, audit
        self.protected = set(protected_resources)
        self.violations = []

    def check_access(self, user_id, resource, sample: bytes) -> bool:
        if resource not in self.protected:
            return True
        try:
            ok = self.provider.verify(user_id, sample)
        except requests.RequestException as e:
            ok = False  # при недоступности провайдера доступ запрещается (fail-closed)
            if self.audit:
                self.audit.record("biometric", "PROVIDER_ERROR", {"error": str(e)}, "MEDIUM")
        if self.audit:
            self.audit.record("biometric", "ACCESS_GRANTED" if ok else "ACCESS_DENIED",
                              {"user": user_id, "resource": resource}, "INFO" if ok else "HIGH")
        if not ok:
            self.violations.append({
                "type": "BIOMETRIC_DENIED", "timestamp": datetime.now(), "source": user_id,
                "details": f"Биометрическая проверка не пройдена при доступе к {resource}",
                "severity": "HIGH"})
        return ok
