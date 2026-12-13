# KNESS SOC AI Incident Assistant

AI-асистент чергового аналітика SOC для автоматичного відсіювання інформаційного шуму (>70% alert fatigue), кореляції розрізнених логів (`Syslog`, `Windows Event Logs`, `Auth logs`) у дерево атаки з мапінгом на **MITRE ATT&CK** (<1 хв), генерації драфту інцидент-тікета та інтерактивного чат-бота.

## Структура проєкту

- `backend/` — Python 3.12 + FastAPI (`uv`), детерміновані парсери, фільтр шуму, графовий корелятор, валідатор MITRE ATT&CK та чат-асистент.
- `frontend/` — React + TypeScript + Vite + Tailwind CSS, інтерактивне дерево атаки, метрики зменшення шуму, експорт інцидент-тікета та SOC-чат.
- `data/mitre/enterprise_index.json` — проіндексований офіційний каталог MITRE ATT&CK Enterprise (15 тактик, 706 технік).
- `data/samples/` — реалістичні набори змішаних сирих логів (Syslog, Windows Event Logs, Auth logs) для демонстрації та тестування.
- `docs/superpowers/` — дизайн-спек і план імплементації.

## Локальний запуск демо

Потрібні Node.js з npm і [uv](https://docs.astral.sh/uv/). Скрипт сам встановить Python 3.12 та backend-залежності через `uv`, а frontend-залежності — через `npm ci`, якщо їх ще немає.

З кореня проєкту запустіть:

```sh
./run-demo.sh
```

Відкрийте <http://127.0.0.1:4173>. API доступне через frontend proxy; перевірити його можна за адресою <http://127.0.0.1:4173/api/health>. Фронтенд збирається у `frontend/dist/`, а потім віддається локальним Vite preview-сервером. Для офлайн-режиму та демонстрації зразка API-ключі не потрібні. Натисніть Ctrl+C у терміналі, щоб зупинити сервери.

Перевірити збірку та поведінку демо-launcher можна командами `cd frontend && npm run build`, `cd backend && uv run --python 3.12 pytest` і `cd backend && uv run --python 3.12 pytest ../tests/test_demo_launcher.py`.
