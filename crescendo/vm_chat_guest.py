"""Paired image only. A fixed, unprivileged forced command, no interactive fallback."""
import json
import os
from pathlib import Path
import pwd
import re
import signal
import stat
import subprocess
import sys
import uuid

# Site-qualified, immutable entry points supply mandatory isolation and provider auth.
# Neither a user's PATH nor the interactive PVEM configuration may select a client.
COMMANDS = {
    "claude": ["/usr/local/libexec/pvem-vm-claude", "--bare", "--print", "--verbose",
               "--input-format", "stream-json", "--output-format", "stream-json",
               "--no-session-persistence", "--no-chrome", "--disable-slash-commands",
               "--setting-sources", "", "--strict-mcp-config", "--mcp-config", '{"mcpServers":{}}',
               "--tools", "", "--disallowed-tools", "*"],
    "codex": ["/usr/local/libexec/pvem-vm-codex", "app-server", "--stdio", "--disable",
              "shell_tool", "--disable", "plugins", "--disable", "hooks",
              "-c", "mcp_servers={}", "-c", 'web_search="disabled"', "-c", 'model_provider="openai"'],
}
WORK = "/var/empty/pvem-chat"


def check(ok):
    if not ok:
        raise ValueError("unavailable")


def unique(pairs):
    obj = dict(pairs)
    check(len(pairs) == len(obj))
    return obj


def read(stream, limit):
    raw = stream.readline(limit + 1)
    check(len(raw) <= limit and raw.endswith(b"\n"))
    obj = json.loads(raw.decode(), object_pairs_hook=unique, parse_constant=lambda _: check(False))
    check(type(obj) is dict)
    return obj


def write(stream, obj):
    stream.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode() + b"\n")
    stream.flush()


def events(process):
    # Bound verbose provider traffic even when the final answer would be tiny.
    for _ in range(1024):
        yield read(process.stdout, 65536)
    check(False)


def claude(process):
    conversation = None
    while True:
        text = yield
        write(process.stdin, {"type": "user", "message": {"role": "user", "content": text}})
        yield  # accepted by the running guest adapter
        answer = None
        for event in events(process):
            kind = event["type"]
            if kind == "system" and event.get("subtype") == "init":
                check(event["tools"] == [] and event["mcp_servers"] == [])
                sid = event["session_id"]
                check(type(sid) is str and sid and conversation in (None, sid))
                conversation = sid
            elif kind == "assistant":
                msg = event["message"]
                check(conversation and event["session_id"] == conversation and msg["role"] == "assistant")
                check(not event.get("error") and not event.get("parent_tool_use_id"))
                check(all(b["type"] in ("thinking", "redacted_thinking", "text") for b in msg["content"]))
                answer = "".join(b["text"] for b in msg["content"] if b["type"] == "text")
            elif kind == "result":
                check(conversation and event["session_id"] == conversation and event["subtype"] == "success")
                check(event["is_error"] is False and not event.get("permission_denials"))
                check(answer and answer == event["result"])
                yield answer
                break
            else:
                check(False)


def result(source, number):
    for event in source:
        if "id" in event:
            check(type(event["id"]) is int and event["id"] == number)
            check("method" not in event and "error" not in event)
            return event["result"]
        check(event["method"] in ("thread/started", "thread/status/changed", "account/rateLimits/updated"))
    check(False)


def codex(process):
    src = events(process)
    write(process.stdin, {"method": "initialize", "id": 1, "params": {
        "clientInfo": {"name": "pvem_chat", "title": "PVEM Chat", "version": "1"}}})
    result(src, 1)
    write(process.stdin, {"method": "initialized", "params": {}})
    write(process.stdin, {"method": "thread/start", "id": 2, "params": {
        "cwd": WORK, "ephemeral": True, "approvalPolicy": "untrusted", "sandbox": "read-only"}})
    info = result(src, 2)
    thread = info["thread"]["id"]
    check(type(thread) is str and thread and info["thread"]["ephemeral"] is True)
    check(info["approvalPolicy"] == "untrusted" and info["sandbox"]["type"] == "readOnly")
    check(info["sandbox"]["networkAccess"] is False)
    number = 2
    while True:
        text = yield
        number += 1
        write(process.stdin, {"method": "turn/start", "id": number, "params": {
            "threadId": thread, "input": [{"type": "text", "text": text}],
            "approvalPolicy": "untrusted", "sandboxPolicy": {"type": "readOnly", "networkAccess": False}}})
        yield
        src = events(process)
        turn = result(src, number)["turn"]["id"]
        check(type(turn) is str and turn)
        answer = None
        for event in src:
            check("id" not in event and "error" not in event)
            method, data = event["method"], event["params"]
            if method == "account/rateLimits/updated":
                continue
            check(data["threadId"] == thread)
            if method == "turn/completed":
                status = data["turn"]
                check(status["id"] == turn and status["status"] == "completed" and not status.get("error"))
                check(type(answer) is str and answer)
                yield answer
                break
            if method == "turn/started":
                check(data["turn"]["id"] == turn)
            elif method in ("item/started", "item/completed"):
                item = data["item"]
                check(data["turnId"] == turn and item["type"] in ("userMessage", "agentMessage", "reasoning"))
                if method == "item/completed" and item["type"] == "agentMessage":
                    answer = item["text"]
            else:
                check(method in ("item/agentMessage/delta", "item/reasoning/summaryTextDelta",
                                 "item/reasoning/summaryPartAdded", "thread/status/changed",
                                 "thread/tokenUsage/updated"))
                check(data.get("turnId", turn) == turn)


# Defense in depth only. The image must keep auth and diagnostics out of model context.
SECRET = re.compile(r"(?i)sk-(?:ant-|proj-)?[a-z0-9_-]{12,}|bearer\s+\S+|-----BEGIN .*PRIVATE KEY"
                    r"|(?:password|api[_ -]?key|access[_ -]?token|secret)\s*[:=]\s*\S+")


def display(text):
    check(type(text) is str and text.strip() and not SECRET.search(text))
    check(all(c.isprintable() or c == "\n" for c in text))
    return text.encode()[:4096].decode(errors="ignore")


def serve(provider, process, incoming, outgoing):
    check(provider in COMMANDS)
    turns = (claude if provider == "claude" else codex)(process)
    next(turns)
    check(process.poll() is None)
    write(outgoing, {"v": 1, "event": "ready", "provider": provider})
    seen = set()
    while True:
        req = read(incoming, 4096)
        check(set(req) == {"v", "id", "text"} and type(req["v"]) is int and req["v"] == 1)
        key, text = req["id"], req["text"]
        check(str(uuid.UUID(key, version=4)) == key and key not in seen)
        check(type(text) is str and text.isprintable() and len(text.encode()) <= 512)
        check(text.strip() and not text.lstrip().startswith(("/", "!")))
        seen.add(key)
        turns.send(text)
        write(outgoing, {"v": 1, "event": "accepted", "id": key})
        answer = display(next(turns))
        write(outgoing, {"v": 1, "event": "assistant", "id": key, "text": answer})
        next(turns)


def main():
    check(os.getuid() == os.geteuid() != 0 and pwd.getpwuid(os.getuid()).pw_name == "ai")
    check(not os.isatty(0) and not os.environ.get("SSH_ORIGINAL_COMMAND") and len(sys.argv) == 2)
    provider = sys.argv[1]
    os.umask(0o077)
    entry = Path(COMMANDS[provider][0])
    for path in (entry, *entry.parents, Path(WORK), *Path(WORK).parents):
        st = path.lstat()
        check(st.st_uid == 0 and not st.st_mode & 0o022)
        if path == entry:
            check(stat.S_ISREG(st.st_mode) and not st.st_mode & (stat.S_ISUID | stat.S_ISGID))
        else:
            check(stat.S_ISDIR(st.st_mode))
    check(not any(Path(WORK).iterdir()))
    env = {"LANG": "C.UTF-8", "PATH": "/usr/bin:/bin", "HOME": WORK}
    with subprocess.Popen(COMMANDS[provider], cwd=WORK, env=env, start_new_session=True,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
        try:
            serve(provider, proc, sys.stdin.buffer, sys.stdout.buffer)
        finally:
            os.killpg(proc.pid, signal.SIGKILL)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit(1)
