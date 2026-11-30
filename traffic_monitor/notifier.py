"""Задание 1.3: отправка оповещений в Telegram и/или Slack.

Настройка через переменные окружения (секреты в Git не хранятся):
  TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID — бот Telegram (создаётся через @BotFather)
  SLACK_WEBHOOK_URL                   — Incoming Webhook Slack
"""
import os

import requests

SEVERITY_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}


class Notifier:
    def __init__(self, min_severity="HIGH", max_messages=10, audit=None):
        self.tg_token = os.getenv("TELEGRAM_BOT_TOKEN")
        self.tg_chat = os.getenv("TELEGRAM_CHAT_ID")
        self.slack_url = os.getenv("SLACK_WEBHOOK_URL")
        self.min_rank = SEVERITY_RANK[min_severity]
        self.max_messages = max_messages
        self.audit = audit

    @property
    def configured(self):
        return bool((self.tg_token and self.tg_chat) or self.slack_url)

    @staticmethod
    def format_alert(v):
        return (f"🚨 [{v['severity']}] {v['type']}\n"
                f"Время: {v['timestamp']}\nИсточник: {v['source']}\n{v['details']}")

    def send_telegram(self, text):
        if not (self.tg_token and self.tg_chat):
            return False
        r = requests.post(f"https://api.telegram.org/bot{self.tg_token}/sendMessage",
                          json={"chat_id": self.tg_chat, "text": text}, timeout=10)
        r.raise_for_status()
        return True

    def send_slack(self, text):
        if not self.slack_url:
            return False
        r = requests.post(self.slack_url, json={"text": text}, timeout=10)
        r.raise_for_status()
        return True

    def notify(self, violations):
        """Отправляет оповещения о нарушениях с severity >= min_severity. Возвращает число отправленных."""
        if not self.configured:
            print("ℹ️ Оповещения не настроены (TELEGRAM_*/SLACK_WEBHOOK_URL не заданы) — пропуск")
            return 0
        selected = [v for v in violations if SEVERITY_RANK.get(v["severity"], 0) >= self.min_rank]
        sent = 0
        for v in selected[: self.max_messages]:
            text = self.format_alert(v)
            for channel, fn in (("telegram", self.send_telegram), ("slack", self.send_slack)):
                try:
                    if fn(text):
                        sent += 1
                        if self.audit:
                            self.audit.record("notifier", f"ALERT_SENT_{channel.upper()}", {"type": v["type"]})
                except requests.RequestException as e:
                    if self.audit:
                        self.audit.record("notifier", f"ALERT_FAILED_{channel.upper()}", {"error": str(e)}, "MEDIUM")
        if len(selected) > self.max_messages:
            note = f"…и ещё {len(selected) - self.max_messages} нарушений (см. отчёт)"
            self.send_telegram(note)
            self.send_slack(note)
        print(f"📨 Отправлено оповещений: {sent}")
        return sent
