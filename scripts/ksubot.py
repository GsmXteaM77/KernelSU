"""Upload build artifacts to Telegram via the Bot API.

Only BOT_TOKEN and CHAT_ID are required (MESSAGE_THREAD_ID is optional
for forum topics). No Telethon and no TELEGRAM_API_ID/TELEGRAM_API_HASH:
the plain Bot API is enough to send documents as a bot.

Note: the Bot API limits bot uploads to 50 MB per file, which is fine
for the Manager APK (~9 MB).
"""

import json
import mimetypes
import os
import re
import sys
import urllib.error
import urllib.request
import uuid

BOT_TOKEN = os.environ.get("BOT_TOKEN")
CHAT_ID = os.environ.get("CHAT_ID")
MESSAGE_THREAD_ID = os.environ.get("MESSAGE_THREAD_ID")
TITLE = os.environ.get("TITLE")
VERSION = os.environ.get("VERSION")
BRANCH = os.environ.get("BRANCH")
RUN_URL = os.environ.get("RUN_URL")
# Overridable for local testing against a mock server.
API_BASE = os.environ.get("TELEGRAM_API_BASE", "https://api.telegram.org")

MAX_FILE_SIZE = 50 * 1024 * 1024  # Bot API upload limit for bots.

try:
    GITHUB_EVENT = json.loads(os.environ.get("GITHUB_EVENT") or "{}")
except (ValueError, TypeError):
    GITHUB_EVENT = {}
if not isinstance(GITHUB_EVENT, dict):
    GITHUB_EVENT = {}
_head_commit = GITHUB_EVENT.get("head_commit")
if not isinstance(_head_commit, dict):
    GITHUB_EVENT.pop("head_commit", None)
_commits = GITHUB_EVENT.get("commits")
if not isinstance(_commits, list):
    GITHUB_EVENT.pop("commits", None)
else:
    GITHUB_EVENT["commits"] = [c for c in _commits if isinstance(c, dict)]

if 'commits' in GITHUB_EVENT:
    commits = GITHUB_EVENT['commits']
    commit_message = ''
    i = len(commits)
    for commit in commits[::-1]:
        msg_line = str(commit.get('message') or '').split('\n')
        msg = msg_line[0].strip()
        if len(msg_line) > 1:
            msg += ' [..]'
        if len(msg) > 100:
            msg = msg[:97] + '...'
        msg += ' by ' + (commit.get('author') or {}).get('username', 'unknown')
        if len(msg) + 1 + len(commit_message) > 600:
            commit_message = f'(other {i} commits)\n{commit_message}'
            break
        else:
            commit_message = f'{msg}\n{commit_message}'
        i -= 1
    commit_message = f'```\n{commit_message.strip()}\n```'
elif 'head_commit' in GITHUB_EVENT:
    msg = str(GITHUB_EVENT["head_commit"].get("message") or "")
    if len(msg) > 256:
        msg = msg[:253] + '...'
    commit_message = f'```\n{msg.strip()}\n```\n'
else:
    commit_message = ''

if 'compare' in GITHUB_EVENT:
    commit_url = str(GITHUB_EVENT.get('compare') or '')
    commit_line = '[Compare](' + commit_url + ')\n'
elif 'head_commit' in GITHUB_EVENT:
    commit_url = str(GITHUB_EVENT['head_commit'].get('url') or '')
    commit_line = '[Commit](' + commit_url + ')\n'
else:
    commit_line = ''


MSG_TEMPLATE = """
**{title}**
Branch: {branch}
#ci_{version}
{commit_message}{commit_url}[Workflow run]({run_url})
""".strip()


def get_caption():
    msg = MSG_TEMPLATE.format(
        title=TITLE,
        branch=BRANCH,
        version=VERSION,
        commit_message=commit_message,
        commit_url=commit_line,
        run_url=RUN_URL,
    )
    if len(msg) > 1024:
        msg = commit_line + f"[Workflow run]({RUN_URL})"
    if BRANCH == "dev":
        msg += "\n⚠️⚠️**DEV VERSION, PLEASE BACKUP BEFORE INSTALLATION**⚠️⚠️"
        msg += "\n⚠️⚠️**测试版，安装前请备份**⚠️⚠️"
    # Telethon's markdown used **bold**; the Bot API legacy Markdown
    # mode uses *bold*. Convert so the caption renders the same.
    msg = re.sub(r"\*\*(.+?)\*\*", r"*\1*", msg, flags=re.DOTALL)
    return msg


def check_environ():
    global MESSAGE_THREAD_ID
    for name, value in (
        ("BOT_TOKEN", BOT_TOKEN),
        ("CHAT_ID", CHAT_ID),
        ("RUN_URL", RUN_URL),
        ("TITLE", TITLE),
        ("VERSION", VERSION),
        ("BRANCH", BRANCH),
    ):
        if not value:
            print(f"[-] Missing {name} environment variable")
            sys.exit(1)
    if MESSAGE_THREAD_ID:
        try:
            MESSAGE_THREAD_ID = int(MESSAGE_THREAD_ID)
        except ValueError:
            print("[-] Invalid MESSAGE_THREAD_ID")
            sys.exit(1)
    else:
        MESSAGE_THREAD_ID = None


def encode_multipart(fields, files):
    """fields: list of (name, value); files: list of (name, path)."""
    boundary = uuid.uuid4().hex
    body = bytearray()
    for name, value in fields:
        body += f"--{boundary}\r\n".encode()
        body += f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode()
        body += str(value).encode() + b"\r\n"
    for name, path in files:
        filename = os.path.basename(path)
        content_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"
        with open(path, "rb") as f:
            data = f.read()
        body += f"--{boundary}\r\n".encode()
        body += (
            f'Content-Disposition: form-data; name="{name}"; '
            f'filename="{filename}"\r\n'
        ).encode()
        body += f"Content-Type: {content_type}\r\n\r\n".encode()
        body += data + b"\r\n"
    body += f"--{boundary}--\r\n".encode()
    return bytes(body), f"multipart/form-data; boundary={boundary}"


class TelegramError(Exception):
    pass


def call_api(method, fields, files):
    body, content_type = encode_multipart(fields, files)
    # Never log this URL: it contains the bot token.
    url = f"{API_BASE}/bot{BOT_TOKEN}/{method}"
    request = urllib.request.Request(
        url, data=body, headers={"Content-Type": content_type}, method="POST"
    )
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            payload = json.loads(response.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", "replace")
        try:
            detail = json.loads(detail).get("description") or detail
        except ValueError:
            pass
        raise TelegramError(f"{method} failed: HTTP {e.code}: {detail}") from None
    except urllib.error.URLError as e:
        raise TelegramError(f"{method} failed: {e.reason}") from None
    if not payload.get("ok"):
        raise TelegramError(
            f"{method} failed: {payload.get('description', 'unknown error')}"
        )
    return payload


def send_files(files, caption):
    base_fields = [("chat_id", CHAT_ID)]
    if MESSAGE_THREAD_ID is not None:
        base_fields.append(("message_thread_id", MESSAGE_THREAD_ID))

    def attempt(parse_mode):
        if len(files) == 1:
            fields = base_fields + [("caption", caption)]
            if parse_mode:
                fields.append(("parse_mode", parse_mode))
            call_api("sendDocument", fields, [("document", files[0])])
        else:
            # Album, caption on the last file, like the Telethon version.
            media = []
            uploads = []
            for idx, path in enumerate(files):
                item = {"type": "document", "media": f"attach://file{idx}"}
                if idx == len(files) - 1:
                    item["caption"] = caption
                    if parse_mode:
                        item["parse_mode"] = parse_mode
                media.append(item)
                uploads.append((f"file{idx}", path))
            fields = base_fields + [("media", json.dumps(media))]
            call_api("sendMediaGroup", fields, uploads)

    try:
        attempt("Markdown")
    except TelegramError as e:
        # A commit message can break Markdown parsing; resend the same
        # caption as plain text instead of losing the upload.
        if "parse" not in str(e).lower():
            raise
        print(f"[!] Markdown caption rejected ({e}); retrying as plain text")
        attempt(None)


def main():
    print("[+] Uploading to telegram")
    check_environ()
    files = sys.argv[1:]
    print("[+] Files:", files)
    if len(files) <= 0:
        print("[-] No files to upload")
        sys.exit(1)
    for path in files:
        if not os.path.isfile(path):
            print(f"[-] File not found: {path}")
            sys.exit(1)
        if os.path.getsize(path) > MAX_FILE_SIZE:
            print(f"[-] File exceeds the Bot API 50 MB limit: {path}")
            sys.exit(1)
    caption = get_caption()
    print("[+] Caption: ")
    print("---")
    print(caption)
    print("---")
    print("[+] Sending")
    send_files(files, caption)
    print("[+] Done!")


if __name__ == "__main__":
    try:
        main()
    except TelegramError as e:
        print(f"[-] An error occurred: {e}")
        raise SystemExit(1)
