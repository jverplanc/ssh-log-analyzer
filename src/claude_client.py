"""Runs Claude Code in non-interactive mode (`claude -p`), which uses the
Claude subscription you logged in with. No API key is needed.

One-time setup:
    1. Install Claude Code: https://code.claude.com/docs/en/overview
    2. Run `claude` once in a terminal and log in with your Claude account.

Quick test, from the project root:
    python src/claude_client.py
"""

import json
import shutil
import subprocess


class ClaudeError(RuntimeError):
    """Something went wrong while asking Claude."""


def ask_claude(
    data: str,
    instruction: str,
    system_prompt: str,
    schema: dict,
    model: str = "sonnet",
    timeout_seconds: int = 300,
) -> dict:
    """Send `data` to Claude with an instruction; get back a dict that matches `schema`."""
    if shutil.which("claude") is None:
        raise ClaudeError("Claude Code is not installed or not on your PATH (see the top of this file).")

    command = [
        "claude", "-p", instruction,
        "--output-format", "json",           # answer as JSON with metadata
        "--json-schema", json.dumps(schema),  # force the answer into our format
        "--system-prompt", system_prompt,     # our instructions instead of the coding-assistant ones
        "--model", model,                     # sonnet: good and uses less of your limits than opus
        "--permission-mode", "dontAsk",       # never edit files or run commands
    ]
    result = subprocess.run(command, input=data, capture_output=True, text=True, timeout=timeout_seconds)

    if result.returncode != 0:
        raise ClaudeError(f"claude exited with code {result.returncode}: {result.stderr or result.stdout}")

    response = json.loads(result.stdout)
    if response.get("is_error"):
        raise ClaudeError(f"Claude returned an error: {response.get('result')}")
    if "structured_output" not in response:
        raise ClaudeError(f"No structured answer. Claude said: {response.get('result')}")
    return response["structured_output"]


if __name__ == "__main__":
    # Smallest possible test: does Claude answer, in our format?
    answer = ask_claude(
        data="Bot entered username: root, password: 123456",
        instruction="Is this SSH log line suspicious?",
        system_prompt="You are a security analyst. Answer briefly.",
        schema={
            "type": "object",
            "properties": {
                "suspicious": {"type": "boolean"},
                "reason": {"type": "string"},
            },
            "required": ["suspicious", "reason"],
        },
    )
    print(answer)