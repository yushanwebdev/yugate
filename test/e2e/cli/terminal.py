"""Runs a shell command under a pseudo-terminal, typing answers as prompts appear.

Usage: python3 terminal.py <command> <json list of [prompt, text to type]>
Prints everything the terminal showed and exits with the command's status.
"""
import json
import os
import pty
import select
import sys
import time

command, steps = sys.argv[1], json.loads(sys.argv[2])
pid, fd = pty.fork()
if pid == 0:
    os.execvp("sh", ["sh", "-c", command])
shown = b""


def read(timeout):
    global shown
    if not select.select([fd], [], [], timeout)[0]:
        return True
    try:
        chunk = os.read(fd, 1024)
    except OSError:  # Linux reports the closed terminal as an error.
        return False
    shown += chunk
    return bool(chunk)


deadline = time.time() + 20
for prompt, text in steps:
    while prompt.encode() not in shown and time.time() < deadline and read(0.2):
        pass
    if prompt.encode() not in shown:
        break
    time.sleep(0.3)
    os.write(fd, text.encode())
while time.time() < deadline and read(0.2):
    pass
if time.time() >= deadline:
    os.kill(pid, 9)
status = os.waitpid(pid, 0)[1]
sys.stdout.write(shown.decode(errors="replace"))
sys.exit(os.waitstatus_to_exitcode(status) & 0xFF)
