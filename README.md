# goit-algo2-hw-06

## Завдання 1 — Bloom Filter (унікальність паролів)

- Файл: `task1_bloom.py`
- Запуск:

```bash
python task1_bloom.py
```

Очікуваний приклад виводу (для даних з умови):

- `Пароль 'password123' — вже використаний.`
- `Пароль 'newpassword' — унікальний.`
- `Пароль 'admin123' — вже використаний.`
- `Пароль 'guest' — унікальний.`

## Завдання 2 — Exact vs HyperLogLog (унікальні IP)

- Файл: `task2_hll.py`
- Вхідні дані: `lms-stage-access.log` (JSON в кожному рядку; IP у полі `remote_addr`)
- Запуск (за замовчуванням читає `./lms-stage-access.log`):

```bash
python task2_hll.py
```

Або з явним шляхом:

```bash
python task2_hll.py --path lms-stage-access.log
```

Скрипт друкує таблицю з:
- точним підрахунком унікальних IP (через `set`)
- оцінкою HyperLogLog
- часом виконання для кожного методу

