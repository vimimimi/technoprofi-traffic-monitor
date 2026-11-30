"""Запуск системы мониторинга сетевого трафика ТехноПрофи (задания 1–3)."""
import json
import os

from traffic_monitor.analyzer import NetworkTrafficAnalyzer
from traffic_monitor.audit import AuditLog
from traffic_monitor.notifier import Notifier
from traffic_monitor.integrations.biometric import (BiometricAccessGate, MockBiometricProvider,
                                                    provider_from_env)
from traffic_monitor.integrations.cloud import uploaders_from_env
from traffic_monitor.integrations.threat_intel import ThreatIntel


def main():
    os.makedirs("output", exist_ok=True)
    audit = AuditLog("logs/audit.jsonl")
    audit.record("system", "MONITORING_STARTED")

    analyzer = NetworkTrafficAnalyzer("ТехноПрофи")
    analyzer.simulate_traffic_data(hours=24, users=50)
    analyzer.simulate_ddos_attack()              # демонстрация Задания 1.1
    analyzer.analyze_traffic_patterns()
    analyzer.detect_policy_violations()
    analyzer.detect_ddos()                       # Задание 1.1

    # Задание 3 (в): базы данных угроз
    ti = ThreatIntel(audit=audit)
    if ti.configured:
        df = analyzer.traffic_df
        top_ext = df[df['is_external']].groupby('destination_ip')['size_bytes'].sum().nlargest(10).index
        analyzer.policy_violations += ti.check_ips(top_ext)
    else:
        print("\nℹ️ MISP/OTX не настроены — проверка по базам угроз пропущена")

    # Задание 3 (a): биометрия при доступе к финансовым документам
    provider = provider_from_env()
    if isinstance(provider, MockBiometricProvider):
        provider.enroll("ivanov", b"fingerprint-ivanov")
    gate = BiometricAccessGate(provider, audit)
    gate.check_access("ivanov", "finance_docs", b"fingerprint-ivanov")   # успех
    gate.check_access("petrov", "finance_docs", b"fingerprint-unknown")  # отказ
    analyzer.policy_violations += gate.violations

    analyzer.generate_security_report()
    analyzer.visualize_traffic()

    for v in analyzer.policy_violations:         # Задание 1.2: аудит нарушений
        audit.record("analyzer", f"VIOLATION_{v['type']}",
                     {"source": v['source'], "details": v['details']}, v['severity'])

    Notifier(audit=audit).notify(analyzer.policy_violations)             # Задание 1.3

    report_path = "output/violations.json"
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(analyzer.policy_violations, f, ensure_ascii=False, indent=2, default=str)

    audit.record("system", "MONITORING_FINISHED", {"violations": len(analyzer.policy_violations)})
    ok, n = audit.verify()
    print(f"\n🧾 Журнал аудита: {n} записей, целостность {'подтверждена' if ok else f'НАРУШЕНА (запись {n})'}")

    for up in uploaders_from_env():              # Задание 3 (б): облако
        for path in (report_path, "logs/audit.jsonl"):
            print(f"☁️ Загружено: {up.upload(path)}")


if __name__ == "__main__":
    main()
