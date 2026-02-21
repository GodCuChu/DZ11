Домашнее задание №11 — Поиск негативных событий

## Задача: проанализировать логи (WinEventLog и DNS) из набора `botsv1.json`, найти подозрительные события и визуализировать топ-10 подозрительных событий.

## Структура репозитория
- `requirements.txt` — зависимости
- `scripts/00_load_and_normalize.py` — загрузка и нормализация JSON -> CSV
- `scripts/01_analyze_winevent.py` — анализ WinEventLog
- `scripts/02_analyze_dns.py` — анализ DNS
- `scripts/03_plot_top10.py` — визуализация top-10
- `outputs/` — CSV и PNG