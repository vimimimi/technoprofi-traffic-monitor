"""
Задание 2: расчёт ROI от внедрения системы мониторинга сетевого трафика.

Запуск:  python -m traffic_monitor.roi   (создаёт docs/ROI_report.md)

Источник стоимости инцидента: IBM / Ponemon Institute, «Cost of a Data Breach Report 2026»
(период март 2025 – февраль 2026): средняя стоимость утечки в мире — 4,99 млн USD;
организации с широким применением ИИ и автоматизации в ИБ экономят в среднем 1,93 млн USD
на одной утечке (≈39%); среднее время выявления и локализации — 247 дней.
Остальные параметры — допущения для среднего предприятия (200 сотрудников); их можно менять.
"""
from dataclasses import dataclass

PONEMON_AVG_BREACH_USD = 4_990_000
PONEMON_SAVINGS_USD = 1_930_000


@dataclass
class Scenario:
    name: str
    breach_cost: float           # стоимость одного инцидента-утечки, USD (Ponemon)
    breach_prob_year: float      # вероятность утечки за год без системы
    leak_loss_reduction: float   # доля сокращения потерь от утечек
    downtime_hours_year: float   # простой сети из-за инцидентов, ч/год
    downtime_cost_hour: float    # стоимость часа простоя, USD
    downtime_reduction: float    # доля сокращения простоя
    implementation_cost: float   # единовременные затраты, USD
    annual_opex: float           # ежегодные затраты, USD
    years: int = 3


SCENARIOS = [
    Scenario("Пессимистичный", PONEMON_AVG_BREACH_USD * 0.5, 0.10, 0.20, 20, 3_000, 0.15, 80_000, 30_000),
    Scenario("Базовый", PONEMON_AVG_BREACH_USD * 0.5, 0.15, 0.30, 40, 3_000, 0.25, 80_000, 30_000),
    Scenario("Оптимистичный", PONEMON_AVG_BREACH_USD, 0.15,
             PONEMON_SAVINGS_USD / PONEMON_AVG_BREACH_USD, 40, 3_000, 0.35, 80_000, 30_000),
]


def calculate(s: Scenario) -> dict:
    expected_leak_loss = s.breach_cost * s.breach_prob_year                 # ожидаемые потери/год
    leak_benefit = expected_leak_loss * s.leak_loss_reduction               # п.3: сокращение потерь от утечек
    downtime_loss = s.downtime_hours_year * s.downtime_cost_hour
    downtime_benefit = downtime_loss * s.downtime_reduction                 # п.2: снижение простоя
    annual_benefit = leak_benefit + downtime_benefit
    total_benefit = annual_benefit * s.years
    total_cost = s.implementation_cost + s.annual_opex * s.years
    net = total_benefit - total_cost
    annual_net = annual_benefit - s.annual_opex
    return {
        "expected_leak_loss": expected_leak_loss, "leak_benefit": leak_benefit,
        "downtime_loss": downtime_loss, "downtime_benefit": downtime_benefit,
        "annual_benefit": annual_benefit, "total_benefit": total_benefit,
        "total_cost": total_cost, "net": net,
        "roi_pct": net / total_cost * 100,
        "payback_months": s.implementation_cost / annual_net * 12 if annual_net > 0 else float("inf"),
    }


def usd(x):
    return f"{x:,.0f}".replace(",", " ")


def build_report() -> str:
    rows = [(s, calculate(s)) for s in SCENARIOS]
    L = ["# Расчёт ROI системы мониторинга сетевого трафика (ТехноПрофи)", ""]
    L += ["## Исходные данные", "",
          f"- **Стоимость инцидента (IBM/Ponemon, Cost of a Data Breach Report 2026):** "
          f"{usd(PONEMON_AVG_BREACH_USD)} USD — средняя по миру стоимость утечки.",
          f"- Экономия при широком применении ИИ/автоматизации в ИБ: {usd(PONEMON_SAVINGS_USD)} USD на утечку "
          f"(≈{PONEMON_SAVINGS_USD / PONEMON_AVG_BREACH_USD * 100:.0f}%) — основа оптимистичного сценария.",
          "- Предприятие среднее (200 сотрудников), поэтому в пессимистичном и базовом сценариях "
          "стоимость утечки принята равной 50% от среднемировой.",
          "- Вероятности, стоимость часа простоя и затраты на внедрение — **допущения**, "
          "которые можно изменить в `traffic_monitor/roi.py`.",
          "- Горизонт расчёта — 3 года. Валюта — USD (в источнике данные в USD).", ""]
    L += ["## Параметры сценариев", "",
          "| Параметр | " + " | ".join(s.name for s, _ in rows) + " |", "|---|---|---|---|"]
    params = [
        ("Стоимость утечки, USD", lambda s: usd(s.breach_cost)),
        ("Вероятность утечки в год", lambda s: f"{s.breach_prob_year:.0%}"),
        ("Сокращение потерь от утечек", lambda s: f"{s.leak_loss_reduction:.0%}"),
        ("Простой, ч/год", lambda s: f"{s.downtime_hours_year:g}"),
        ("Стоимость часа простоя, USD", lambda s: usd(s.downtime_cost_hour)),
        ("Сокращение простоя", lambda s: f"{s.downtime_reduction:.0%}"),
        ("Внедрение (единовременно), USD", lambda s: usd(s.implementation_cost)),
        ("Эксплуатация в год, USD", lambda s: usd(s.annual_opex)),
    ]
    for label, f in params:
        L.append(f"| {label} | " + " | ".join(f(s) for s, _ in rows) + " |")

    L += ["", "## Формулы", "",
          "- Ожидаемые потери от утечек/год = стоимость утечки × вероятность утечки",
          "- Выгода от сокращения утечек/год = ожидаемые потери × доля сокращения",
          "- Выгода от снижения простоя/год = часы простоя × стоимость часа × доля сокращения",
          "- Затраты за период = внедрение + эксплуатация × годы",
          "- **ROI = (суммарная выгода − затраты) / затраты × 100%**",
          "- Срок окупаемости (мес.) = затраты на внедрение / (годовая выгода − годовая эксплуатация) × 12", ""]
    L += ["## Результаты (3 года)", "",
          "| Показатель | " + " | ".join(s.name for s, _ in rows) + " |", "|---|---|---|---|"]
    res = [
        ("Ожидаемые потери от утечек в год, USD", "expected_leak_loss", usd),
        ("Выгода: сокращение потерь от утечек в год, USD", "leak_benefit", usd),
        ("Потери от простоя в год, USD", "downtime_loss", usd),
        ("Выгода: снижение простоя в год, USD", "downtime_benefit", usd),
        ("Суммарная выгода за 3 года, USD", "total_benefit", usd),
        ("Суммарные затраты за 3 года, USD", "total_cost", usd),
        ("Чистый эффект, USD", "net", usd),
        ("**ROI, %**", "roi_pct", lambda x: f"**{x:,.0f}%**".replace(",", " ")),
        ("Окупаемость, мес.", "payback_months", lambda x: f"{x:.1f}"),
    ]
    for label, key, f in res:
        L.append(f"| {label} | " + " | ".join(f(r[key]) for _, r in rows) + " |")

    base = rows[1][1]
    L += ["", "## Вывод", "",
          f"В базовом сценарии ROI за 3 года составляет {base['roi_pct']:,.0f}%".replace(",", " ") +
          f", система окупается за ≈{base['payback_months']:.0f} мес. "
          "Основной вклад даёт сокращение потерь от утечек данных; снижение простоя — вторичный эффект. "
          "В пессимистичном сценарии ROI близок к нулю (система едва окупается за 3 года), в оптимистичном — многократно превышает затраты. "
          "Расчёт чувствителен к вероятности утечки и стоимости инцидента — их следует уточнять по данным предприятия.", ""]
    return "\n".join(L)


if __name__ == "__main__":
    text = build_report()
    with open("docs/ROI_report.md", "w", encoding="utf-8") as f:
        f.write(text)
    print(text)
