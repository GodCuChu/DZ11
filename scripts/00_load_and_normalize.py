# Автор: UstichenkoMY
# scripts/00_load_and_normalize.py (исправленная версия)
# Загружает botsv1.json, нормализует, сохраняет CSV для WinEventLog и DNS

import json
from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
DATA_PATH = ROOT / "botsv1.json"
OUT = ROOT / "outputs"
OUT.mkdir(parents=True, exist_ok=True)

def load_json(path):
    with open(path, 'r', encoding='utf-8') as f:
        return json.load(f)

def main():
    if not DATA_PATH.exists():
        print(f"[!] Не найден {DATA_PATH}. Поместите botsv1.json в корень проекта.")
        return

    raw = load_json(DATA_PATH)
    rows = []
    for item in raw:
        if isinstance(item, dict) and 'result' in item:
            rows.append(item['result'])
        else:
            rows.append(item)

    # Преобразуем в DataFrame (normalize)
    df = pd.json_normalize(rows, sep='_')
    df.to_csv(OUT / "botsv1_full.csv", index=False)
    print("[+] Полный дамп сохранён:", OUT / "botsv1_full.csv")

    # --- Фильтрация WinEventLog (по строкам) ---
    # Создаём Series с False по умолчанию
    mask_win = pd.Series(False, index=df.index)

    # Если есть колонка 'sourcetype' — ищем в ней упоминания WinEventLog или 'win'
    if 'sourcetype' in df.columns:
        mask_win = df['sourcetype'].astype(str).str.contains('win', case=False, na=False)

    # Если нет, но есть signature_id (типичный для WinEvent), используем это как признак
    elif 'signature_id' in df.columns:
        mask_win = df['signature_id'].notna()

    # При прочих вариантах — попробуем найти колонки, связанные с Event/Signature
    else:
        event_cols = [c for c in df.columns if 'event' in c.lower() or 'signature' in c.lower() or 'EventCode' in c]
        if event_cols:
            # считаем, что строки с непустыми этими полями относятся к WinEventLog
            mask_win = df[event_cols].notna().any(axis=1)

    # --- Фильтрация DNS (по строкам) ---
    mask_dns = pd.Series(False, index=df.index)
    if 'app' in df.columns:
        mask_dns = df['app'].astype(str).str.contains('dns', case=False, na=False)
    if 'QueryName' in df.columns:
        # объединяем маски: либо app==dns, либо есть QueryName
        mask_dns = mask_dns | df['QueryName'].notna()
    if not mask_dns.any() and 'eventtype' in df.columns:
        # попытка: если в eventtype встречается 'dns'
        mask_dns = df['eventtype'].astype(str).str.contains('dns', case=False, na=False)

    # Получаем датафреймы
    winevent = df[mask_win].copy() if mask_win.any() else pd.DataFrame(columns=df.columns)
    dns = df[mask_dns].copy() if mask_dns.any() else pd.DataFrame(columns=df.columns)

    # Сохраним удобные CSV (даже если пустые — создаём заглушки)
    winevent.to_csv(OUT / "suspicious_winevent_raw.csv", index=False)
    dns.to_csv(OUT / "suspicious_dns_raw.csv", index=False)
    print("[+] Сохранены: suspicious_winevent_raw.csv, suspicious_dns_raw.csv")
    print(f"[+] WinEvent records: {len(winevent)}, DNS records: {len(dns)}")

if __name__ == "__main__":
    main()
