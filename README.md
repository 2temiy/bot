# Telegram AI Moderator Bot

Готовый Telegram-бот для модерации группы:
- проверяет текст;
- проверяет картинки;
- удаляет токсичное/шоковое содержимое;
- может мутить нарушителей;
- защищает от флуда;
- пишет лог в отдельный чат;
- показывает меню в личке Telegram.

## Что улучшено

### Меню в Telegram
- `/start` открывает меню;
- есть кнопки: статус, команды, правила, как добавить в группу;
- автоматически настраиваются команды бота и кнопка меню в личных чатах.

### Модерация
- regex для оскорблений родителей/семьи;
- OpenAI moderation для текста;
- OpenAI moderation для фото;
- предупреждения сохраняются в `data/warnings.json`.

### Антиспам
- если пользователь флудит сообщениями, бот удаляет сообщение и даёт мут;
- лимиты настраиваются через `.env`.

### Whitelist
- можно исключить админов;
- можно указать владельца и trusted users через `.env`.

## Быстрый старт локально

```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
# Заполни BOT_TOKEN и OPENAI_API_KEY
python main.py
```

По умолчанию бот запускается в `polling` режиме.

## Как добавить в группу
1. Создай бота через BotFather.
2. Напиши ему `/start`, чтобы Telegram показал меню и команды.
3. Добавь бота в группу.
4. Дай права администратора:
   - Delete messages
   - Restrict members
5. Если хочешь логи — создай отдельный чат/канал и добавь туда бота.
6. Узнай `LOG_CHAT_ID` и впиши его в `.env`.

## Режим 24/7

### Для теста
Используй `MODE=polling` на VPS или локальной машине.

### Для нормального 24/7
Используй `MODE=webhook` на Render / Railway / Fly.io.

В `.env`:

```env
MODE=webhook
WEBHOOK_URL=https://your-domain.example
WEBHOOK_SECRET=some_long_secret
PORT=10000
HOST=0.0.0.0
```

После деплоя Telegram будет слать апдейты на:

```text
https://your-domain.example/telegram/webhook
```

Проверка состояния:

```text
/health
```

## Важные переменные `.env`

```env
OWNER_USER_IDS=123456789
TRUSTED_USER_IDS=111111111,222222222
WHITELIST_ADMINS=true
SPAM_WINDOW_SECONDS=12
SPAM_MAX_MESSAGES=6
AUTO_MUTE_SPAM_MINUTES=15
```

## Что можно улучшить дальше
- видео / GIF moderation;
- SQLite/Postgres вместо JSON;
- web dashboard для логов;
- отдельный классификатор именно под family insults;
- список исключений по словам и чатам.
