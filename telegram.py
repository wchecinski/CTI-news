"""Minimal Telegram Bot API client (standard library only).

The bot token comes from the TELEGRAM_BOT_TOKEN environment variable and is never stored in the
database, returned by the API or written to the log. The request URL contains the token, so errors
are reported with the method name only.

Environment:
  TELEGRAM_BOT_TOKEN   token from @BotFather; without it Telegram alerts are off
  TELEGRAM_API_BASE    API address (default https://api.telegram.org); tests point it to a fake server
"""
import json
import os
import urllib.error
import urllib.request

DEFAULT_BASE = "https://api.telegram.org"
_ME = {}


class TelegramError(Exception):
    def __init__(self, code, description, retry_after=None):
        super().__init__(f"{code}: {description}" if code else description)
        self.code = code
        self.description = description
        self.retry_after = retry_after


def token():
    return os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()


def configured():
    return bool(token())


def call(method, payload=None, timeout=20):
    """POST a Bot API method with a JSON body; returns the `result` or raises TelegramError."""
    tok = token()
    if not tok:
        raise TelegramError(0, "TELEGRAM_BOT_TOKEN is not set")
    base = os.environ.get("TELEGRAM_API_BASE", DEFAULT_BASE).rstrip("/")
    req = urllib.request.Request(f"{base}/bot{tok}/{method}", data=json.dumps(payload or {}).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read() or b"{}")
        except ValueError:
            body = {}
        params = body.get("parameters") or {}
        raise TelegramError(e.code, str(body.get("description") or f"HTTP {e.code}"), params.get("retry_after"))
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        reason = getattr(e, "reason", e)
        raise TelegramError(0, f"{method}: network error ({type(reason).__name__}: {reason})")
    except ValueError:
        raise TelegramError(0, f"{method}: invalid response")
    if not body.get("ok"):
        raise TelegramError(body.get("error_code") or 0, str(body.get("description") or "request failed"))
    return body.get("result")


def get_me():
    """The bot's own account (cached per token)."""
    tok = token()
    if _ME.get("token") != tok:
        _ME.update(token=tok, me=call("getMe"))
    return _ME["me"]


def send_message(chat_id, text, keyboard=None, reply_to=None):
    payload = {"chat_id": chat_id, "text": text, "parse_mode": "HTML",
               "link_preview_options": {"is_disabled": True}}
    if keyboard:
        payload["reply_markup"] = {"inline_keyboard": keyboard}
    if reply_to:
        payload["reply_parameters"] = {"message_id": reply_to, "allow_sending_without_reply": True}
    return call("sendMessage", payload)


def edit_keyboard(chat_id, message_id, keyboard):
    return call("editMessageReplyMarkup", {"chat_id": chat_id, "message_id": message_id,
                                           "reply_markup": {"inline_keyboard": keyboard or []}})


def answer_callback(callback_id, text=""):
    return call("answerCallbackQuery", {"callback_query_id": callback_id, "text": text[:190]})


def get_updates(offset, timeout=30):
    return call("getUpdates", {"offset": offset, "timeout": timeout,
                               "allowed_updates": ["message", "callback_query"]}, timeout=timeout + 15)
