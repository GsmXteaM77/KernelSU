import asyncio
import os
import sys
from telethon import TelegramClient
import json

# Credentials come from the environment only. Previously committed values
# must be rotated by the owner; removal does not revoke git-history copies.
API_ID = os.environ.get("TELEGRAM_API_ID") or os.environ.get("API_ID")
API_HASH = os.environ.get("TELEGRAM_API_HASH") or os.environ.get("API_HASH")


BOT_TOKEN = os.environ.get("BOT_TOKEN")
CHAT_ID = os.environ.get("CHAT_ID")
MESSAGE_THREAD_ID = os.environ.get("MESSAGE_THREAD_ID")
TITLE = os.environ.get("TITLE")
VERSION = os.environ.get("VERSION")
BRANCH = os.environ.get("BRANCH")
RUN_URL = os.environ.get("RUN_URL")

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
    return msg


def check_environ():
    global CHAT_ID, MESSAGE_THREAD_ID, API_ID
    if not API_ID or not API_HASH:
        print("[-] Missing TELEGRAM_API_ID/TELEGRAM_API_HASH environment variables")
        exit(1)
    try:
        API_ID = int(API_ID)
    except (TypeError, ValueError):
        print("[-] Invalid TELEGRAM_API_ID")
        exit(1)
    if BOT_TOKEN is None:
        print("[-] Invalid BOT_TOKEN")
        exit(1)
    if CHAT_ID is None:
        print("[-] Invalid CHAT_ID")
        exit(1)
    else:
        try:
            CHAT_ID = int(CHAT_ID)
        except:
            pass
    if RUN_URL is None:
        print("[-] Invalid RUN_URL")
        exit(1)
    if TITLE is None:
        print("[-] Invalid TITLE")
        exit(1)
    if VERSION is None:
        print("[-] Invalid VERSION")
        exit(1)
    if BRANCH is None:
        print("[-] Invalid BRANCH")
        exit(1)
    if MESSAGE_THREAD_ID is not None and MESSAGE_THREAD_ID != "":
        try:
            MESSAGE_THREAD_ID = int(MESSAGE_THREAD_ID)
        except:
            print("[-] Invaild MESSAGE_THREAD_ID")
            exit(1)
    else:
        MESSAGE_THREAD_ID = None


async def main():
    print("[+] Uploading to telegram")
    check_environ()
    files = sys.argv[1:]
    print("[+] Files:", files)
    if len(files) <= 0:
        print("[-] No files to upload")
        exit(1)
    print("[+] Logging in Telegram with bot")
    script_dir = os.path.dirname(os.path.abspath(sys.argv[0]))
    session_dir = os.path.join(script_dir, "ksubot")
    async with await TelegramClient(session=session_dir, api_id=API_ID, api_hash=API_HASH).start(bot_token=BOT_TOKEN) as bot:
        caption = [""] * len(files)
        caption[-1] = get_caption()
        print("[+] Caption: ")
        print("---")
        print(caption)
        print("---")
        print("[+] Sending")
        await bot.send_file(entity=CHAT_ID, file=files, caption=caption, reply_to=MESSAGE_THREAD_ID, parse_mode="markdown")
        print("[+] Done!")

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except Exception as e:
        print(f"[-] An error occurred: {e}")
        raise SystemExit(1)
