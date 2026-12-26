"""Summarise each attacker IP into one short profile.

An AI can't read 145,000 log lines, so we first squeeze them into one small
summary per IP. Only IPs that tried to log in or ran commands are kept;
plain connect/disconnect noise is left out.

"""

import json

from pyspark.sql import DataFrame, SparkSession
from pyspark.sql import functions as F

EVENTS_PATH = "data/processed/events"
PROFILES_PATH = "data/processed/ip_profiles.jsonl"


def get_spark() -> SparkSession:
    """Start Spark on this machine, with all times in UTC."""
    spark = (
        SparkSession.builder.appName("ssh-log-analyzer")
        .master("local[*]")
        .config("spark.sql.session.timeZone", "UTC")
        .config("spark.sql.shuffle.partitions", "8")
        .config("spark.ui.showConsoleProgress", "false")
        .getOrCreate()
    )
    spark.sparkContext.setLogLevel("ERROR")
    return spark


def clean_text(column: str):
    """Remove spaces and line breaks around a value (F.trim only removes spaces)."""
    return F.regexp_replace(column, r"^\s+|\s+$", "")


def busiest_5_minutes(logins: DataFrame) -> DataFrame:
    """Per IP: the highest number of logins in any 5-minute window (how fast it attacks)."""
    return (
        logins.groupBy("ip", F.window("timestamp", "5 minutes")).count()
        .groupBy("ip").agg(F.max("count").alias("max_logins_in_5_min"))
    )


def build_profiles(events: DataFrame) -> DataFrame:
    """One row per IP that logged in or ran a command."""
    active = events.filter(F.col("event_type").isin("login", "exec_command"))
    logins = active.filter(F.col("event_type") == "login")

    profiles = active.groupBy("ip").agg(
        F.min("timestamp").cast("string").alias("first_seen"),
        F.max("timestamp").cast("string").alias("last_seen"),
        F.countDistinct("session_id").alias("sessions"),
        F.count(F.when(F.col("event_type") == "login", 1)).alias("logins"),
        F.countDistinct("user").alias("distinct_users"),
        F.countDistinct("password").alias("distinct_passwords"),
        # A sample of what was tried and done, so the AI has evidence.
        # F.when(...) without otherwise is empty for non-login rows; collect_set skips empties.
        F.slice(F.array_sort(F.collect_set(
            F.when(F.col("event_type") == "login", F.concat_ws(":", "user", "password"))
        )), 1, 10).alias("sample_credentials"),
        F.slice(F.collect_set(clean_text("command")), 1, 20).alias("commands"),
    )
    return (
        profiles.join(busiest_5_minutes(logins), on="ip", how="left")
        .fillna({"max_logins_in_5_min": 0})
        # Most interesting first: IPs that ran commands, then the busiest ones.
        .orderBy(F.desc(F.size("commands")), F.desc("logins"))
    )


def save_jsonl(profiles: DataFrame, path: str) -> int:
    """Write one JSON object per line. Returns how many profiles were written."""
    rows = [row.asDict() for row in profiles.collect()]
    with open(path, "w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    return len(rows)


if __name__ == "__main__":
    spark = get_spark()
    events = spark.read.parquet(EVENTS_PATH)
    count = save_jsonl(build_profiles(events), PROFILES_PATH)
    print(f"Wrote {count:,} IP profiles to {PROFILES_PATH}")
    with open(PROFILES_PATH, encoding="utf-8") as f:
        print("Example profile:\n" + f.readline())
    spark.stop()