"""AI: let Claude classify attacker profiles, instead of the ruleset.

Reads data/processed/ip_profiles.jsonl (made by src/profiles.py), sends the
profiles to Claude in small batches, and saves the answers as alerts with the
same columns as the ruleset's alerts, so both can be compared later.

Run from the project root:
    python src/ai_detect.py --dry-run          # show what would be sent, no Claude call
    python src/ai_detect.py --limit 5          # classify the 5 most active IPs
    python src/ai_detect.py --limit 50         # more, once it works

Output: data/processed/ai_alerts.csv
"""

import argparse
import csv
import json

from claude_client import ClaudeError, ask_claude

PROFILES_PATH = "data/processed/ip_profiles.jsonl"
PROMPT_PATH = "prompts/classify_ip.md"
OUTPUT_PATH = "data/processed/ai_alerts.csv"

CATEGORIES = [
    "scanner", "brute_force", "password_spraying", "botnet_credential",
    "reconnaissance", "malware_delivery", "human_operator", "unclear",
]

# The shape Claude's answer must have. Claude Code checks it for us.
ANSWER_SCHEMA = {
    "type": "object",
    "properties": {
        "results": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "ip": {"type": "string"},
                    "category": {"type": "string", "enum": CATEGORIES},
                    "severity": {"type": "string", "enum": ["low", "medium", "high", "critical"]},
                    "mitre": {"type": "string"},
                    "reason": {"type": "string"},
                },
                "required": ["ip", "category", "severity", "mitre", "reason"],
            },
        }
    },
    "required": ["results"],
}

# Same columns as the ruleset's alerts (src/detect.py).
ALERT_COLUMNS = ["rule_id", "rule_name", "severity", "key", "window_start", "window_end", "count", "details"]


def load_profiles(path: str, limit: int) -> list[dict]:
    """Read the first `limit` profiles (the file is sorted: most logins first)."""
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for _, line in zip(range(limit), f)]


def batches(items: list, size: int):
    """Split a list into chunks of `size`."""
    for start in range(0, len(items), size):
        yield items[start:start + size]


def classify_batch(profiles: list[dict], system_prompt: str) -> list[dict]:
    """Ask Claude to classify a few profiles. Returns one result per profile."""
    answer = ask_claude(
        data=json.dumps(profiles, ensure_ascii=False, indent=2),
        instruction="Classify every attacker profile in the JSON on standard input.",
        system_prompt=system_prompt,
        schema=ANSWER_SCHEMA,
    )
    return answer["results"]


def to_alert(result: dict, profile: dict) -> dict:
    """Turn one AI answer into a row with the same columns as the ruleset's alerts."""
    return {
        "rule_id": "AI",
        "rule_name": result["category"],
        "severity": result["severity"],
        "key": result["ip"],
        "window_start": profile["first_seen"],
        "window_end": profile["last_seen"],
        "count": profile["logins"],
        "details": f"{result['mitre']}: {result['reason']}",
    }


def save_alerts(alerts: list[dict], path: str) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=ALERT_COLUMNS)
        writer.writeheader()
        writer.writerows(alerts)


def main() -> None:
    parser = argparse.ArgumentParser(description="Classify attacker IPs with Claude.")
    parser.add_argument("--limit", type=int, default=5, help="how many IPs to classify (default 5)")
    parser.add_argument("--batch-size", type=int, default=10, help="IPs per Claude call (default 10)")
    parser.add_argument("--dry-run", action="store_true", help="print the first batch, don't call Claude")
    args = parser.parse_args()

    with open(PROMPT_PATH, encoding="utf-8") as f:
        system_prompt = f.read()
    profiles = load_profiles(PROFILES_PATH, args.limit)
    by_ip = {p["ip"]: p for p in profiles}
    print(f"Loaded {len(profiles)} profiles")

    if args.dry_run:
        first = next(batches(profiles, args.batch_size))
        print("\n--- SYSTEM PROMPT ---\n" + system_prompt)
        print("--- DATA SENT (first batch) ---\n" + json.dumps(first, ensure_ascii=False, indent=2))
        return

    alerts = []
    for number, batch in enumerate(batches(profiles, args.batch_size), start=1):
        print(f"Batch {number}: asking Claude about {len(batch)} IPs...")
        try:
            results = classify_batch(batch, system_prompt)
        except ClaudeError as error:
            print(f"  skipped: {error}")
            continue
        for result in results:
            if result["ip"] in by_ip:  # ignore any IP Claude made up
                alerts.append(to_alert(result, by_ip[result["ip"]]))

    save_alerts(alerts, OUTPUT_PATH)
    print(f"\nSaved {len(alerts)} AI alerts to {OUTPUT_PATH}")
    for alert in alerts:
        print(f"  {alert['key']:<16} {alert['rule_name']:<18} {alert['severity']:<8} {alert['details']}")


if __name__ == "__main__":
    main()