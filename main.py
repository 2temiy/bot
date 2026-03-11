import asyncio
import base64
import html
import json
import logging
import os
import re
import tempfile
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Deque, Dict, Optional, Set, Tuple

import uvicorn
from dotenv import load_dotenv
from fastapi import FastAPI, Header, HTTPException, Request
from openai import OpenAI
from telegram import (
    BotCommand,
    BotCommandScopeAllPrivateChats,
    BotCommandScopeDefault,
    BotCommandScopeAllGroupChats,
    Chat,
    ChatPermissions,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    MenuButtonCommands,
    Update,
)
from telegram.constants import ChatType
from telegram.ext import (
    Application,
    ApplicationBuilder,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

load_dotenv()

logging.basicConfig(
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
)
logger = logging.getLogger("tg-moderator")

BOT_TOKEN = os.getenv("BOT_TOKEN", "")
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")
LOG_CHAT_ID = int(os.getenv("LOG_CHAT_ID", "0") or 0)
WEBHOOK_URL = os.getenv("WEBHOOK_URL", "").rstrip("/")
WEBHOOK_SECRET = os.getenv("WEBHOOK_SECRET", "")
PORT = int(os.getenv("PORT", "8080"))
HOST = os.getenv("HOST", "0.0.0.0")
MODE = os.getenv("MODE", "polling").lower()  # polling | webhook
BOT_PUBLIC_URL = os.getenv("BOT_PUBLIC_URL", WEBHOOK_URL).rstrip("/")
BOT_NAME = os.getenv("BOT_NAME", "AI Moderator")

# Moderation thresholds
TEXT_FLAG_SCORE = float(os.getenv("TEXT_FLAG_SCORE", "0.60"))
IMAGE_FLAG_SCORE = float(os.getenv("IMAGE_FLAG_SCORE", "0.70"))
AUTO_MUTE_MINUTES = int(os.getenv("AUTO_MUTE_MINUTES", "60"))
DELETE_ON_PARENT_INSULT = os.getenv("DELETE_ON_PARENT_INSULT", "true").lower() == "true"
DELETE_ON_IMAGE_FLAG = os.getenv("DELETE_ON_IMAGE_FLAG", "true").lower() == "true"
DELETE_ON_TEXT_FLAG = os.getenv("DELETE_ON_TEXT_FLAG", "true").lower() == "true"

# Spam/flood control
SPAM_WINDOW_SECONDS = int(os.getenv("SPAM_WINDOW_SECONDS", "12"))
SPAM_MAX_MESSAGES = int(os.getenv("SPAM_MAX_MESSAGES", "6"))
AUTO_MUTE_SPAM_MINUTES = int(os.getenv("AUTO_MUTE_SPAM_MINUTES", "15"))
DELETE_SPAM_MESSAGES = os.getenv("DELETE_SPAM_MESSAGES", "true").lower() == "true"
MAX_TEXT_LENGTH_FOR_AI = int(os.getenv("MAX_TEXT_LENGTH_FOR_AI", "4000"))

# Trust / whitelist
OWNER_USER_IDS = {int(x) for x in os.getenv("OWNER_USER_IDS", "").split(",") if x.strip().isdigit()}
TRUSTED_USER_IDS = {int(x) for x in os.getenv("TRUSTED_USER_IDS", "").split(",") if x.strip().isdigit()}
WHITELIST_ADMINS = os.getenv("WHITELIST_ADMINS", "true").lower() == "true"

# Local state file
DATA_DIR = Path(os.getenv("DATA_DIR", "./data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
WARNINGS_PATH = DATA_DIR / "warnings.json"

if not BOT_TOKEN:
    raise RuntimeError("BOT_TOKEN is required")
if not OPENAI_API_KEY:
    raise RuntimeError("OPENAI_API_KEY is required")

client = OpenAI(api_key=OPENAI_API_KEY)
app = FastAPI(title="Telegram AI Moderator")
telegram_app: Optional[Application] = None
message_buckets: Dict[Tuple[int, int], Deque[float]] = defaultdict(deque)

PARENT_INSULT_PATTERNS = [
    r"\bмамк[ауеийоы]\b",
    r"\bтво(ю|я)\s+мать\b",
    r"\bебал\s+(твою\s+)?мать\b",
    r"\bмать\s+твою\b",
    r"\bродител(ей|ям|ями|и)\b.*\b(оскорб|сдох|дохн|еб|е6|пош)\w*",
    r"\bсын\s+(шлюхи|проститутки)\b",
    r"\bтво(его|их|ю)\s+(батю|батюню|батю|отца|мать|маму|родаков)\b",
]

LEET_MAP = str.maketrans({
    "@": "а",
    "4": "ч",
    "3": "з",
    "0": "о",
    "1": "і",
    "$": "с",
    "6": "б",
    "8": "в",
    "x": "х",
})


@dataclass
class Verdict:
    flagged: bool
    reason: str
    score: float
    category: str
    details: Dict[str, Any]


def load_warnings() -> Dict[str, int]:
    if not WARNINGS_PATH.exists():
        return {}
    try:
        return json.loads(WARNINGS_PATH.read_text("utf-8"))
    except Exception:
        logger.exception("Failed to load warnings.json")
        return {}


def save_warnings(warnings: Dict[str, int]) -> None:
    try:
        WARNINGS_PATH.write_text(json.dumps(warnings, ensure_ascii=False, indent=2), "utf-8")
    except Exception:
        logger.exception("Failed to save warnings.json")


def warning_key(chat_id: int, user_id: int) -> str:
    return f"{chat_id}:{user_id}"


def increment_warning(chat_id: int, user_id: int) -> int:
    warnings = load_warnings()
    key = warning_key(chat_id, user_id)
    warnings[key] = int(warnings.get(key, 0)) + 1
    save_warnings(warnings)
    return warnings[key]


def get_warning_count(chat_id: int, user_id: int) -> int:
    return int(load_warnings().get(warning_key(chat_id, user_id), 0))


def normalize_text(text: str) -> str:
    text = text.lower().translate(LEET_MAP)
    text = re.sub(r"https?://\S+", " link ", text)
    text = re.sub(r"[_\-\.|,;:!?/\\+*`~\[\](){}<>'\"]+", " ", text)
    text = re.sub(r"\s+", " ", text)
    text = re.sub(r"(?<=\b[а-яіїєґa-z])\s+(?=[а-яіїєґa-z]\b)", "", text)
    return text.strip()


def detect_parent_insult(text: str) -> Optional[str]:
    normalized = normalize_text(text)
    for pattern in PARENT_INSULT_PATTERNS:
        if re.search(pattern, normalized, re.IGNORECASE):
            return pattern
    return None


def score_from_categories_scores(scores_obj: Any, priorities: Tuple[str, ...]) -> Tuple[float, str]:
    best_score = 0.0
    best_category = "none"
    for name in priorities:
        value = getattr(scores_obj, name, None)
        if value is None:
            alt = name.replace("/", "_").replace("-", "_")
            value = getattr(scores_obj, alt, None)
        if isinstance(value, (int, float)) and value > best_score:
            best_score = float(value)
            best_category = name
    return best_score, best_category


def moderate_text_openai(text: str) -> Verdict:
    response = client.moderations.create(model="omni-moderation-latest", input=text[:MAX_TEXT_LENGTH_FOR_AI])
    result = response.results[0]
    score, category = score_from_categories_scores(
        result.category_scores,
        (
            "harassment",
            "harassment_threatening",
            "hate",
            "hate_threatening",
            "sexual",
            "sexual_minors",
            "violence",
            "violence_graphic",
            "illicit",
            "illicit/violent",
        ),
    )
    flagged = bool(result.flagged) and score >= TEXT_FLAG_SCORE
    return Verdict(
        flagged=flagged,
        reason="openai_text_moderation",
        score=score,
        category=category,
        details={
            "flagged": bool(result.flagged),
            "categories": result.categories.model_dump() if hasattr(result.categories, "model_dump") else {},
            "scores": result.category_scores.model_dump() if hasattr(result.category_scores, "model_dump") else {},
        },
    )


def file_to_data_url(path: str) -> str:
    with open(path, "rb") as f:
        encoded = base64.b64encode(f.read()).decode("ascii")
    return f"data:image/jpeg;base64,{encoded}"


def moderate_image_openai(path: str, caption: str = "") -> Verdict:
    payload = [{"type": "image_url", "image_url": {"url": file_to_data_url(path)}}]
    if caption:
        payload.insert(0, {"type": "text", "text": caption[:MAX_TEXT_LENGTH_FOR_AI]})

    response = client.moderations.create(model="omni-moderation-latest", input=payload)
    result = response.results[0]
    score, category = score_from_categories_scores(
        result.category_scores,
        (
            "sexual",
            "sexual_minors",
            "violence",
            "violence_graphic",
        ),
    )
    flagged = bool(result.flagged) and score >= IMAGE_FLAG_SCORE
    return Verdict(
        flagged=flagged,
        reason="openai_image_moderation",
        score=score,
        category=category,
        details={
            "flagged": bool(result.flagged),
            "categories": result.categories.model_dump() if hasattr(result.categories, "model_dump") else {},
            "scores": result.category_scores.model_dump() if hasattr(result.category_scores, "model_dump") else {},
        },
    )


async def log_action(context: ContextTypes.DEFAULT_TYPE, text: str) -> None:
    if not LOG_CHAT_ID:
        return
    try:
        await context.bot.send_message(LOG_CHAT_ID, text, parse_mode="HTML", disable_web_page_preview=True)
    except Exception:
        logger.exception("Failed to send log message")


async def is_trusted_user(chat: Chat, user_id: int, context: ContextTypes.DEFAULT_TYPE) -> bool:
    if user_id in OWNER_USER_IDS or user_id in TRUSTED_USER_IDS:
        return True
    if not WHITELIST_ADMINS:
        return False
    try:
        member = await context.bot.get_chat_member(chat.id, user_id)
        return member.status in {"administrator", "creator"}
    except Exception:
        logger.exception("Failed to read chat member status")
        return False


async def mute_user(update: Update, context: ContextTypes.DEFAULT_TYPE, minutes: int, why: str) -> None:
    if not update.effective_chat or not update.effective_user:
        return
    until = datetime.now(timezone.utc) + timedelta(minutes=minutes)
    permissions = ChatPermissions(can_send_messages=False)
    try:
        await context.bot.restrict_chat_member(
            chat_id=update.effective_chat.id,
            user_id=update.effective_user.id,
            permissions=permissions,
            until_date=until,
        )
        await log_action(
            context,
            f"🔇 <b>Мут</b> | user_id=<code>{update.effective_user.id}</code> | {minutes} мин | причина: {html.escape(why)}",
        )
    except Exception:
        logger.exception("Failed to mute user")


async def delete_message(update: Update, context: ContextTypes.DEFAULT_TYPE, why: str) -> None:
    if not update.effective_chat or not update.effective_message:
        return
    try:
        await context.bot.delete_message(
            chat_id=update.effective_chat.id,
            message_id=update.effective_message.message_id,
        )
        await log_action(
            context,
            f"🗑 <b>Удалено</b> | chat=<code>{update.effective_chat.id}</code> | причина: {html.escape(why)}",
        )
    except Exception:
        logger.exception("Failed to delete message")


async def reply_menu(target_message, private_only: bool = True) -> None:
    keyboard = InlineKeyboardMarkup(
        [
            [InlineKeyboardButton("📊 Статус", callback_data="menu_status"), InlineKeyboardButton("🛠 Команды", callback_data="menu_help")],
            [InlineKeyboardButton("➕ Как добавить в группу", callback_data="menu_add")],
            [InlineKeyboardButton("⚙️ Что модерируется", callback_data="menu_rules")],
        ]
    )
    text = (
        f"<b>{html.escape(BOT_NAME)}</b>\n\n"
        "Я модерирую текст и фото, умею удалять нарушения, давать мут и писать логи.\n\n"
        "Нажми кнопку ниже или используй команды из меню Telegram."
    )
    await target_message.reply_text(text, reply_markup=keyboard, parse_mode="HTML", disable_web_page_preview=True)


def status_text() -> str:
    return (
        f"<b>{html.escape(BOT_NAME)}</b>\n"
        f"Режим: <code>{html.escape(MODE)}</code>\n"
        f"Text threshold: <code>{TEXT_FLAG_SCORE:.2f}</code>\n"
        f"Image threshold: <code>{IMAGE_FLAG_SCORE:.2f}</code>\n"
        f"Flood: <code>{SPAM_MAX_MESSAGES}</code> сообщений / <code>{SPAM_WINDOW_SECONDS}</code> сек\n"
        f"Мут за спам: <code>{AUTO_MUTE_SPAM_MINUTES}</code> мин\n"
        f"Whitelist admins: <code>{WHITELIST_ADMINS}</code>"
    )


HELP_TEXT = (
    "<b>Команды</b>\n"
    "/start — открыть меню\n"
    "/menu — показать меню\n"
    "/help — помощь\n"
    "/status — статус бота\n\n"
    "<b>Как использовать</b>\n"
    "1. Добавь бота в группу.\n"
    "2. Выдай права администратора: удаление сообщений и ограничение участников.\n"
    "3. Бот начнёт модерировать текст и фото автоматически."
)

RULES_TEXT = (
    "<b>Что я модерирую</b>\n"
    "• оскорбления родителей и семьи\n"
    "• жёсткие оскорбления, угрозы, hate\n"
    "• порно / sexual content\n"
    "• расчленёнку, кровь, graphic violence\n"
    "• флуд и спам\n\n"
    "Админов и доверенных пользователей можно исключить через .env."
)

ADD_TEXT = (
    "<b>Как добавить меня в группу</b>\n"
    "1. Открой профиль бота.\n"
    "2. Нажми <b>Add to Group</b>.\n"
    "3. Выбери группу.\n"
    "4. После добавления выдай права администратора:\n"
    "   • Delete messages\n"
    "   • Restrict members\n"
    "5. Для логов добавь меня в отдельный чат и впиши LOG_CHAT_ID."
)


async def start_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.effective_message:
        return
    await reply_menu(update.effective_message)


async def menu_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.effective_message:
        return
    await reply_menu(update.effective_message)


async def help_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if update.effective_message:
        await update.effective_message.reply_text(HELP_TEXT, parse_mode="HTML")


async def status_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if update.effective_message:
        await update.effective_message.reply_text(status_text(), parse_mode="HTML")


async def button_handler(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    if not query:
        return
    await query.answer()
    mapping = {
        "menu_status": status_text(),
        "menu_help": HELP_TEXT,
        "menu_add": ADD_TEXT,
        "menu_rules": RULES_TEXT,
    }
    text = mapping.get(query.data or "", "Меню недоступно")
    try:
        await query.edit_message_text(text, reply_markup=query.message.reply_markup if query.message else None, parse_mode="HTML")
    except Exception:
        await query.message.reply_text(text, parse_mode="HTML")


async def detect_spam(update: Update, context: ContextTypes.DEFAULT_TYPE) -> bool:
    if not update.effective_chat or not update.effective_user or not update.effective_message:
        return False
    key = (update.effective_chat.id, update.effective_user.id)
    now = time.time()
    bucket = message_buckets[key]
    while bucket and now - bucket[0] > SPAM_WINDOW_SECONDS:
        bucket.popleft()
    bucket.append(now)

    if len(bucket) < SPAM_MAX_MESSAGES:
        return False

    count = increment_warning(update.effective_chat.id, update.effective_user.id)
    if DELETE_SPAM_MESSAGES:
        await delete_message(update, context, f"flood/spam ({len(bucket)} msgs/{SPAM_WINDOW_SECONDS}s)")
    await mute_user(update, context, AUTO_MUTE_SPAM_MINUTES, f"флуд/спам, предупреждений: {count}")
    bucket.clear()
    return True


async def handle_text(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.effective_message
    chat = update.effective_chat
    user = update.effective_user
    if not msg or not chat or not user:
        return

    if chat.type == ChatType.PRIVATE:
        return
    if chat.type not in {ChatType.GROUP, ChatType.SUPERGROUP}:
        return
    if await is_trusted_user(chat, user.id, context):
        return

    text = (msg.text or msg.caption or "").strip()
    if not text:
        return

    if await detect_spam(update, context):
        return

    matched = detect_parent_insult(text)
    if matched:
        count = increment_warning(chat.id, user.id)
        if DELETE_ON_PARENT_INSULT:
            await delete_message(update, context, f"parent insult regex: {matched}")
        await mute_user(update, context, AUTO_MUTE_MINUTES, f"оскорбление родителей/семьи, предупреждений: {count}")
        return

    try:
        verdict = await asyncio.to_thread(moderate_text_openai, text)
    except Exception:
        logger.exception("Text moderation failed")
        return

    if verdict.flagged and DELETE_ON_TEXT_FLAG:
        count = increment_warning(chat.id, user.id)
        await delete_message(update, context, f"{verdict.category} score={verdict.score:.3f}")
        if verdict.category in {"harassment_threatening", "hate_threatening", "violence", "violence_graphic", "illicit/violent"}:
            await mute_user(update, context, AUTO_MUTE_MINUTES, f"{verdict.category} ({verdict.score:.2f}), предупреждений: {count}")


async def handle_photo(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.effective_message
    chat = update.effective_chat
    user = update.effective_user
    if not msg or not chat or not user or not msg.photo:
        return
    if chat.type not in {ChatType.GROUP, ChatType.SUPERGROUP}:
        return
    if await is_trusted_user(chat, user.id, context):
        return

    if await detect_spam(update, context):
        return

    largest = msg.photo[-1]
    tmp_path = None
    try:
        telegram_file = await context.bot.get_file(largest.file_id)
        with tempfile.NamedTemporaryFile(delete=False, suffix=".jpg") as tmp:
            tmp_path = tmp.name
        await telegram_file.download_to_drive(custom_path=tmp_path)
        caption = msg.caption or ""
        verdict = await asyncio.to_thread(moderate_image_openai, tmp_path, caption)
    except Exception:
        logger.exception("Image moderation failed")
        return
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass

    if verdict.flagged and DELETE_ON_IMAGE_FLAG:
        count = increment_warning(chat.id, user.id)
        await delete_message(update, context, f"image {verdict.category} score={verdict.score:.3f}")
        if verdict.category in {"violence_graphic", "sexual_minors", "violence"}:
            await mute_user(update, context, AUTO_MUTE_MINUTES, f"image {verdict.category} ({verdict.score:.2f}), предупреждений: {count}")


@app.post("/telegram/webhook")
async def telegram_webhook(request: Request, x_telegram_bot_api_secret_token: Optional[str] = Header(default=None)):
    if WEBHOOK_SECRET and x_telegram_bot_api_secret_token != WEBHOOK_SECRET:
        raise HTTPException(status_code=403, detail="Invalid webhook secret")
    if telegram_app is None:
        raise HTTPException(status_code=503, detail="Application not ready")

    data = await request.json()
    update = Update.de_json(data, telegram_app.bot)
    await telegram_app.process_update(update)
    return {"ok": True}


@app.get("/health")
async def health_get():
    return {
        "ok": True,
        "mode": MODE,
        "bot_name": BOT_NAME,
        "public_url": BOT_PUBLIC_URL,
    }


async def configure_bot(application: Application) -> None:
    private_commands = [
        BotCommand("start", "Открыть меню"),
        BotCommand("menu", "Показать меню"),
        BotCommand("help", "Помощь"),
        BotCommand("status", "Статус бота"),
    ]
    group_commands = [
        BotCommand("status", "Статус бота"),
        BotCommand("help", "Помощь"),
    ]
    await application.bot.set_my_commands(private_commands, scope=BotCommandScopeAllPrivateChats())
    await application.bot.set_my_commands(group_commands, scope=BotCommandScopeAllGroupChats())
    await application.bot.set_my_commands(private_commands, scope=BotCommandScopeDefault())
    await application.bot.set_chat_menu_button(menu_button=MenuButtonCommands())
    await application.bot.set_my_description(
        "AI-модератор для Telegram: текст, фото, антиспам, муты и логи."
    )
    await application.bot.set_my_short_description("AI-модератор группы с меню и антиспамом")


async def post_init(application: Application) -> None:
    await configure_bot(application)
    if MODE == "webhook":
        if not WEBHOOK_URL:
            raise RuntimeError("WEBHOOK_URL is required in webhook mode")
        await application.bot.set_webhook(
            url=f"{WEBHOOK_URL}/telegram/webhook",
            secret_token=WEBHOOK_SECRET or None,
            allowed_updates=["message", "callback_query"],
            drop_pending_updates=True,
        )
        logger.info("Webhook set to %s/telegram/webhook", WEBHOOK_URL)


async def post_shutdown(application: Application) -> None:
    if MODE == "webhook":
        try:
            await application.bot.delete_webhook(drop_pending_updates=False)
        except Exception:
            logger.exception("Failed to delete webhook on shutdown")


def build_application() -> Application:
    application = (
        ApplicationBuilder()
        .token(BOT_TOKEN)
        .post_init(post_init)
        .post_shutdown(post_shutdown)
        .build()
    )
    application.add_handler(CommandHandler("start", start_command))
    application.add_handler(CommandHandler("menu", menu_command))
    application.add_handler(CommandHandler("help", help_command))
    application.add_handler(CommandHandler("status", status_command))
    application.add_handler(CallbackQueryHandler(button_handler))
    application.add_handler(MessageHandler(filters.PHOTO, handle_photo))
    application.add_handler(MessageHandler((filters.TEXT | filters.CAPTION) & ~filters.COMMAND, handle_text))
    return application


async def run_webhook_mode() -> None:
    global telegram_app
    telegram_app = build_application()
    await telegram_app.initialize()
    await telegram_app.start()

    config = uvicorn.Config(app, host=HOST, port=PORT, log_level="info")
    server = uvicorn.Server(config)
    await server.serve()

    await telegram_app.stop()
    await telegram_app.shutdown()


def run_polling_mode() -> None:
    application = build_application()
    application.run_polling(allowed_updates=["message", "callback_query"])


if __name__ == "__main__":
    if MODE == "webhook":
        asyncio.run(run_webhook_mode())
    else:
        run_polling_mode()
