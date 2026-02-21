# Автор: UstichenkoMY
# scripts/01_analyze_winevent.py
# Анализ WinEventLog: выделение подозрительных EventID и ключевых слов в полях

import pandas as pd
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "outputs"
IN_FILE = OUT / "suspicious_winevent_raw.csv"

def load():
    try:
        df = pd.read_csv(IN_FILE, dtype=str)
    except FileNotFoundError:
        print(f"[!] Не найден файл {IN_FILE}. Запустите сначала 00_load_and_normalize.py")
        raise
    return df

def normalize_time(df):
    if '_time' in df.columns:
        df['_time'] = pd.to_datetime(df['_time'], errors='coerce')
    return df

def main():
    df = load()
    df = normalize_time(df)

    # Список EventID/Signature, которые считаем подозрительными (строки, т.к. CSV)
    suspicious_ids = set(map(str, [4625, 4624, 4688, 4672, 4698, 1102, 4720, 4703, 4689]))

    # Безопасное получение столбца signature_id
    def check_id(x):
        try:
            return str(int(x)) if pd.notna(x) and str(x).strip() != '' else ''
        except Exception:
            return str(x) if pd.notna(x) else ''

    if 'signature_id' in df.columns:
        df['sig_str'] = df['signature_id'].apply(check_id)
    else:
        df['sig_str'] = ''

    df['is_suspicious_by_id'] = df['sig_str'].apply(lambda x: x in suspicious_ids)

    # Поиск ключевых слов в теле события/командной строке
    keywords = ['powershell', 'pwsh', 'cmd.exe', 'base64', 'invoke-expression', 'invoke-webrequest', 'nc.exe', 'net user', 'schtasks', 'wmic', 'rundll32']
    fields_to_scan = [c for c in df.columns if c.lower() in ('body','message','process_command_line','commandline','command')]

    def has_kw(row):
        for f in fields_to_scan:
            v = row.get(f, '')
            if pd.isna(v):
                continue
            s = str(v).lower()
            for kw in keywords:
                if kw in s:
                    return True
        return False

    df['is_suspicious_by_kw'] = df.apply(has_kw, axis=1)
    df['suspicion_score'] = df['is_suspicious_by_id'].astype(int) + df['is_suspicious_by_kw'].astype(int)

    sus = df[df['suspicion_score'] > 0].copy()
    sus = sus.sort_values(by='suspicion_score', ascending=False)

    sus.to_csv(OUT / "suspicious_events_win.csv", index=False)
    print("[+] Сохранён файл suspicious_events_win.csv. Количество подозрительных записей:", len(sus))

if __name__ == "__main__":
    main()
