# Автор: UstichenkoMY
# scripts/03_plot_top10.py
# Строит график Top-10 подозрительных событий (WinEvent + DNS)

import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "outputs"

win_f = OUT / "suspicious_events_win.csv"
dns_f = OUT / "suspicious_events_dns.csv"

# Загрузим, если есть
win = pd.read_csv(win_f, dtype=str) if win_f.exists() else pd.DataFrame()
dns = pd.read_csv(dns_f, dtype=str) if dns_f.exists() else pd.DataFrame()

# Подсчёт частот
win_counts = pd.Series(dtype=int)
dns_counts = pd.Series(dtype=int)

if not win.empty:
    # используем signature_id если есть, иначе signature/message snippet
    key = 'signature_id' if 'signature_id' in win.columns else 'sig_str' if 'sig_str' in win.columns else None
    if key:
        win_counts = win[key].fillna('unknown').value_counts()
    else:
        # fallback: часть сообщения
        win_counts = win['body'].fillna('unknown').apply(lambda x: str(x)[:50]).value_counts()

if not dns.empty:
    key = 'QueryName' if 'QueryName' in dns.columns else 'queryname' if 'queryname' in dns.columns else None
    if key:
        dns_counts = dns[key].fillna('unknown').value_counts()
    else:
        dns_counts = pd.Series(dtype=int)

# Создадим единый DF: event, count, type
top_win_df = (win_counts.rename_axis('event').reset_index(name='count').assign(type='WinEvent') if not win_counts.empty else pd.DataFrame(columns=['event','count','type']))
top_dns_df = (dns_counts.rename_axis('event').reset_index(name='count').assign(type='DNS') if not dns_counts.empty else pd.DataFrame(columns=['event','count','type']))

combined = pd.concat([top_win_df, top_dns_df], ignore_index=True)
combined = combined.sort_values('count', ascending=False).head(10)

if combined.empty:
    print("[!] Нет данных для визуализации. Убедитесь, что вы запустили предыдущие скрипты.")
else:
    plt.figure(figsize=(12,7))
    sns.barplot(data=combined, x='count', y='event', hue='type')
    plt.title('Top-10 подозрительных событий (WinEvent + DNS) — UstichenkoMY')
    plt.xlabel('Количество')
    plt.ylabel('Событие / домен (усечено)')
    plt.tight_layout()
    out_path = OUT / "top10_suspicious.png"
    plt.savefig(out_path, dpi=200)
    print("[+] Сохранён график:", out_path)
    plt.show()
