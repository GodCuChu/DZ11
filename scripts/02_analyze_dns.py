# Автор: UstichenkoMY
# scripts/02_analyze_dns.py
# Анализ DNS-логов: простые эвристики для пометки подозрительных доменов

import pandas as pd
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "outputs"
IN_FILE = OUT / "suspicious_dns_raw.csv"

def load():
    try:
        df = pd.read_csv(IN_FILE, dtype=str)
    except FileNotFoundError:
        print(f"[!] Не найден файл {IN_FILE}. Запустите сначала 00_load_and_normalize.py")
        raise
    return df

# Простая мера "энропии" для поддомена (оценка рандомности)
def has_high_entropy(s: str) -> bool:
    if not s:
        return False
    # Берём первую часть до точки
    part = s.split('.')[0]
    # Если много цифр + букв и длина > 6, считаем подозрительным
    digits = sum(c.isdigit() for c in part)
    letters = sum(c.isalpha() for c in part)
    if len(part) >= 8 and digits/ max(1, len(part)) > 0.3 and letters/ max(1, len(part)) > 0.3:
        return True
    # Также если часть содержит длинную последовательность случайных букв/цифр (regex)
    if re.search(r'[a-z0-9]{8,}', part, re.IGNORECASE):
        return True
    return False

def main():
    df = load()
    if '_time' in df.columns:
        df['_time'] = pd.to_datetime(df['_time'], errors='coerce')

    def mark(row):
        q = str(row.get('QueryName','') or '')
        et = str(row.get('eventtype','') or '').lower()
        if 'suspicious' in et or 'beacon' in et or 'dns_beaconing' in et:
            return True
        if has_high_entropy(q):
            return True
        # поддомены 'c2.' или 'cmd.' или похожие паттерны — подозрительны
        if q.lower().startswith('c2.') or '.c2.' in q.lower() or q.lower().startswith('cmd.') :
            return True
        return False

    df['is_suspicious'] = df.apply(mark, axis=1)
    sus = df[df['is_suspicious']].copy()
    sus.to_csv(OUT / "suspicious_events_dns.csv", index=False)
    print("[+] Сохранён suspicious_events_dns.csv. Найдено подозрительных DNS-запросов:", len(sus))

if __name__ == "__main__":
    main()
