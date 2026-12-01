"""应用配置。"""
from pathlib import Path

PROJECT_NAME = '课堂留言板'
PORT = 5000
SESSION_COOKIE_NAME = 'message_board_session'
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = 'Lax'
SESSION_COOKIE_SECURE = False  # 本地 HTTP；使用 HTTPS 时设为 True
MAX_CONTENT_LENGTH = 64 * 1024
PASSWORD_MAX_AGE_SECONDS = 90 * 24 * 60 * 60
MAX_FAILURES = 5
LOCK_SECONDS = 10 * 60
SESSION_IDLE_SECONDS = 15 * 60
ATTACK_LOG = str(Path(__file__).resolve().parent / 'instance' / 'security.jsonl')
