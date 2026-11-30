"""
Система мониторинга сетевого трафика предприятия (базовый класс из лекции 07)
+ Задание 1.1: обнаружение DDoS-атак по анализу пакетов в секунду.
"""
from collections import defaultdict
from datetime import datetime, timedelta

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd


class NetworkTrafficAnalyzer:
    def __init__(self, company_name="ТехноПрофи"):
        self.company_name = company_name
        self.policy_violations = []

        self.security_policies = {
            'max_daily_external_traffic': 10737418240,  # 10 ГБ
            'blocked_ports': [21, 23, 135, 139, 445],
            'suspicious_ips': ['192.168.1.100', '10.0.0.15'],
            'work_hours': {'start': 9, 'end': 18},
            'allowed_protocols': ['HTTP', 'HTTPS', 'SSH', 'SMTP', 'DNS'],
        }
        self.anomaly_patterns = {
            'port_scan': {'threshold': 100, 'window_minutes': 5},
            # Задание 1.1: порог в пакетах в секунду на один адрес назначения
            # и минимальная длительность превышения (секунд)
            'ddos_attack': {'threshold_pps': 100, 'min_duration_sec': 3},
            'data_exfiltration': {'threshold': 524288000, 'window_minutes': 60},
        }
        print(f"Инициализирован анализатор трафика для: {company_name}")

    # ------------------------------------------------------------------ данные
    def simulate_traffic_data(self, hours=24, users=50):
        print(f"\nГенерация имитационных данных за {hours} часов...")
        np.random.seed(42)
        departments_list = ['Финансы', 'IT', 'Маркетинг', 'HR', 'Продажи', 'Руководство']
        protocols_list = ['HTTP', 'HTTPS', 'SSH', 'SMTP', 'FTP', 'DNS', 'RDP']
        port_map = {'HTTP': 80, 'HTTPS': 443, 'SSH': 22, 'SMTP': 25,
                    'FTP': 21, 'DNS': 53, 'RDP': 3389}
        start_time = datetime.now() - timedelta(hours=hours)

        timestamps, sources, destinations = [], [], []
        protocols, ports, sizes, departments = [], [], [], []

        for _ in range(10000):
            timestamps.append(start_time + timedelta(seconds=int(np.random.randint(0, hours * 3600))))
            user_id = np.random.randint(1, users + 1)
            departments.append(np.random.choice(departments_list, p=[0.1, 0.2, 0.15, 0.1, 0.3, 0.15]))
            sources.append(f"192.168.1.{user_id}")

            if np.random.random() > 0.7:  # 30% внешний трафик
                destinations.append(".".join(str(np.random.randint(1, 255)) for _ in range(4)))
            else:
                destinations.append(f"192.168.1.{np.random.randint(1, users + 1)}")

            protocol = np.random.choice(protocols_list, p=[0.3, 0.4, 0.05, 0.05, 0.05, 0.1, 0.05])
            protocols.append(protocol)
            ports.append(port_map[protocol])
            sizes.append(min(int(np.random.lognormal(mean=10, sigma=2)), 65535))

        self.traffic_df = pd.DataFrame({
            'timestamp': timestamps, 'source_ip': sources, 'destination_ip': destinations,
            'protocol': protocols, 'port': ports, 'size_bytes': sizes, 'department': departments,
        }).sort_values('timestamp')
        print(f"Сгенерировано {len(self.traffic_df)} записей трафика")
        return self.traffic_df

    def simulate_ddos_attack(self, target_ip="192.168.1.10", duration_sec=10, pps=300, n_sources=200):
        """Добавляет в имитационные данные DDoS-атаку (для демонстрации Задания 1.1).
        Вызывать до analyze_traffic_patterns()."""
        start = self.traffic_df['timestamp'].max().floor('s') - pd.Timedelta(hours=1)
        n = duration_sec * pps
        attackers = [".".join(str(np.random.randint(1, 255)) for _ in range(4)) for _ in range(n_sources)]
        attack = pd.DataFrame({
            'timestamp': [start + pd.Timedelta(seconds=i // pps) for i in range(n)],
            'source_ip': np.random.choice(attackers, n),
            'destination_ip': target_ip,
            'protocol': 'HTTP',
            'port': 80,
            'size_bytes': np.random.randint(60, 1500, n),
            'department': 'Внешний',
        })
        self.traffic_df = pd.concat([self.traffic_df, attack]).sort_values('timestamp')
        print(f"Добавлена имитация DDoS-атаки на {target_ip}: {n} пакетов за {duration_sec} с")

    # ------------------------------------------------------------- нарушения
    def detect_policy_violations(self):
        print("\n" + "=" * 60)
        print("АНАЛИЗ НАРУШЕНИЙ ПОЛИТИК БЕЗОПАСНОСТИ")
        print("=" * 60)
        violations = []

        # 1. Заблокированные порты
        blocked = self.traffic_df[self.traffic_df['port'].isin(self.security_policies['blocked_ports'])]
        if not blocked.empty:
            print(f"⚠️ Обнаружено использование заблокированных портов: {len(blocked)} случаев")
            for _, row in blocked.head().iterrows():
                violations.append({
                    'type': 'BLOCKED_PORT', 'timestamp': row['timestamp'], 'source': row['source_ip'],
                    'details': f"Использование порта {row['port']}", 'severity': 'HIGH'})

        # 2. Нерабочее время
        self.traffic_df['hour'] = self.traffic_df['timestamp'].dt.hour
        wh = self.security_policies['work_hours']
        after = self.traffic_df[(self.traffic_df['hour'] < wh['start']) | (self.traffic_df['hour'] > wh['end'])]
        if len(after) > 100:
            print(f"⚠️ Подозрительная активность в нерабочее время: {len(after)} событий")
            for dept, count in after.groupby('department').size().items():
                if count > 50:
                    violations.append({
                        'type': 'AFTER_HOURS_ACTIVITY', 'timestamp': datetime.now(),
                        'source': f"Отдел {dept}",
                        'details': f"{count} сетевых событий в нерабочее время", 'severity': 'MEDIUM'})

        # 3. Сканирование портов
        self.traffic_df['time_window'] = self.traffic_df['timestamp'].dt.floor('5min')
        cand = self.traffic_df.groupby(['source_ip', 'time_window']).agg(
            {'port': 'nunique', 'destination_ip': 'nunique'}).reset_index()
        scans = cand[(cand['port'] > 50) & (cand['destination_ip'] > 10)]
        if not scans.empty:
            print(f"⚠️ Обнаружено потенциальное сканирование портов: {len(scans)} случаев")
            for _, row in scans.iterrows():
                violations.append({
                    'type': 'PORT_SCAN', 'timestamp': row['time_window'], 'source': row['source_ip'],
                    'details': f"Обращение к {row['port']} портам за 5 минут", 'severity': 'HIGH'})

        self.policy_violations = violations
        return violations

    # --------------------------------------------------- Задание 1.1: DDoS
    def detect_ddos(self):
        """Обнаружение DDoS: считает пакеты в секунду (pps) на каждый адрес назначения.
        Атака фиксируется, если pps выше порога не менее min_duration_sec секунд."""
        cfg = self.anomaly_patterns['ddos_attack']
        print("\n" + "=" * 60)
        print("ОБНАРУЖЕНИЕ DDoS-АТАК (пакетов в секунду)")
        print("=" * 60)

        df = self.traffic_df.copy()
        df['second'] = df['timestamp'].dt.floor('s')
        pps = df.groupby(['destination_ip', 'second']).agg(
            packets=('source_ip', 'size'), sources=('source_ip', 'nunique')).reset_index()
        hot = pps[pps['packets'] > cfg['threshold_pps']]

        found = []
        for dst, g in hot.groupby('destination_ip'):
            if len(g) < cfg['min_duration_sec']:
                continue
            found.append({
                'type': 'DDOS_ATTACK', 'timestamp': g['second'].min(), 'source': f"-> {dst}",
                'details': (f"Цель {dst}: пик {int(g['packets'].max())} пакетов/с "
                            f"(порог {cfg['threshold_pps']}), {len(g)} с превышения, "
                            f"уникальных источников: {int(g['sources'].max())}"),
                'severity': 'HIGH'})

        if found:
            print(f"🚨 Обнаружено DDoS-атак: {len(found)}")
            for v in found:
                print(f"  - {v['details']}")
        else:
            print("✅ DDoS-атак не обнаружено")
        self.policy_violations = self.policy_violations + found
        return found

    # --------------------------------------------------------------- анализ
    def analyze_traffic_patterns(self):
        print("\n" + "=" * 60)
        print("АНАЛИЗ ПАТТЕРНОВ ТРАФИКА")
        print("=" * 60)
        df = self.traffic_df
        result = {}

        proto = df['protocol'].value_counts()
        print("\n📊 Распределение по протоколам:")
        for p, c in proto.items():
            print(f"  {p}: {c} ({c / len(df) * 100:.1f}%)")
        result['protocol_distribution'] = proto

        dept = df.groupby('department').agg({'size_bytes': 'sum', 'source_ip': 'nunique'}) \
                 .sort_values('size_bytes', ascending=False)
        dept['size_mb'] = dept['size_bytes'] / (1024 * 1024)
        print("\n🏢 Сетевой трафик по отделам:")
        for d, row in dept.iterrows():
            print(f"  {d}: {row['size_mb']:.1f} МБ от {row['source_ip']} пользователей")
        result['department_traffic'] = dept

        df['is_external'] = ~df['destination_ip'].str.startswith('192.168.1.')
        ext = int(df['is_external'].sum())
        print(f"\n🌐 Внешний трафик: {ext} событий ({ext / len(df) * 100:.1f}%)")
        print(f"🏠 Внутренний трафик: {len(df) - ext} событий ({(len(df) - ext) / len(df) * 100:.1f}%)")

        total_mb = df['size_bytes'].sum() / (1024 * 1024)
        print(f"\n💾 Общий объём трафика: {total_mb:.1f} МБ")
        if total_mb > self.security_policies['max_daily_external_traffic'] / (1024 * 1024):
            print("🚨 ПРЕВЫШЕН ЛИМИТ ВНЕШНЕГО ТРАФИКА!")
        return result

    def generate_security_report(self):
        df = self.traffic_df
        print("\n" + "=" * 60)
        print("ОТЧЕТ ПО БЕЗОПАСНОСТИ СЕТЕВОГО ТРАФИКА")
        print("=" * 60)
        print(f"Предприятие: {self.company_name}")
        print(f"Период анализа: {df['timestamp'].min()} - {df['timestamp'].max()}")
        print(f"Всего событий: {len(df)}")

        if self.policy_violations:
            print(f"\n🚨 ОБНАРУЖЕННЫЕ НАРУШЕНИЯ: {len(self.policy_violations)}")
            counts = defaultdict(int)
            for v in self.policy_violations:
                counts[v['type']] += 1
            for t, c in counts.items():
                print(f"  - {t}: {c} случаев")
        else:
            print("\n✅ Критических нарушений не обнаружено")

        print("\n" + "-" * 60)
        print("РЕКОМЕНДАЦИИ ПО УЛУЧШЕНИЮ БЕЗОПАСНОСТИ:")
        rec = []
        if len(df[df['protocol'] == 'HTTP']) > len(df[df['protocol'] == 'HTTPS']) * 0.5:
            rec.append("Увеличить использование HTTPS вместо HTTP для шифрования трафика")
        if df['port'].nunique() > 100:
            rec.append("Рассмотреть возможность ограничения используемых портов")
        types = {v['type'] for v in self.policy_violations}
        if 'AFTER_HOURS_ACTIVITY' in types:
            rec.append("Внедрить строгий контроль доступа в нерабочее время")
        if 'PORT_SCAN' in types:
            rec.append("Настроить IDS/IPS для автоматического блокирования сканирования портов")
        if 'DDOS_ATTACK' in types:
            rec.append("Включить rate limiting / защиту от DDoS на периметре для атакованных узлов")
        for i, r in enumerate(rec, 1):
            print(f"{i}. {r}")
        return rec

    def visualize_traffic(self, path='output/network_traffic_analysis.png'):
        df = self.traffic_df
        fig, axes = plt.subplots(2, 2, figsize=(14, 10))
        fig.suptitle(f'Анализ сетевого трафика предприятия {self.company_name}', fontsize=16)

        df['hour'] = df['timestamp'].dt.hour
        hourly = df.groupby('hour').size()
        axes[0, 0].bar(hourly.index, hourly.values)
        axes[0, 0].set_title('Трафик по часам суток')
        axes[0, 0].axvspan(0, 9, alpha=0.2, color='red', label='Нерабочее время')
        axes[0, 0].axvspan(18, 24, alpha=0.2, color='red')
        axes[0, 0].legend()

        pd_ = df['protocol'].value_counts()
        axes[0, 1].pie(pd_.values, labels=pd_.index, autopct='%1.1f%%')
        axes[0, 1].set_title('Распределение по протоколам')

        dept = df.groupby('department')['size_bytes'].sum() / (1024 * 1024)
        axes[1, 0].bar(dept.index, dept.values)
        axes[1, 0].set_title('Объём трафика по отделам (МБ)')
        axes[1, 0].tick_params(axis='x', rotation=45)

        ext = int(df['is_external'].sum())
        axes[1, 1].bar(['Внутренний', 'Внешний'], [len(df) - ext, ext], color=['lightblue', 'lightcoral'])
        axes[1, 1].set_title('Внутренний vs внешний трафик')

        plt.tight_layout()
        plt.savefig(path, dpi=150, bbox_inches='tight')
        plt.close(fig)
        print(f"📊 Графики сохранены в файл '{path}'")
