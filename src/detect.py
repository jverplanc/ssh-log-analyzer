from functools import reduce

import yaml
from pyspark.sql import DataFrame, SparkSession
from pyspark.sql import functions as F

EVENTS_PATH = "data/processed/events"
RULES_PATH = "config/rules.yaml"
ALERTS_PATH = "data/processed/alerts"

# Every rule produces alerts with exactly these columns.
ALERT_COLUMNS = ["rule_id", "rule_name", "severity", "key", "window_start", "window_end", "count", "details"]


def get_spark() -> SparkSession:
    """Start Spark on this machine, with all times in UTC."""
    spark = (
        SparkSession.builder.appName("ssh-log-analyzer")
        .master("local[*]")
        .config("spark.sql.session.timeZone", "UTC")
        # Small data on a laptop: few partitions is much faster than the default 200.
        .config("spark.sql.shuffle.partitions", "8")
        # Hide the progress bars so the results are readable.
        .config("spark.ui.showConsoleProgress", "false")
        .getOrCreate()
    )
    spark.sparkContext.setLogLevel("ERROR")
    return spark


def load_rules(path: str) -> list[dict]:
    """Read the list of rules from the YAML file."""
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)["rules"]


def add_rule_info(alerts: DataFrame, rule: dict) -> DataFrame:
    """Add the rule's id, name and severity, and put the columns in a fixed order."""
    return (
        alerts.withColumn("rule_id", F.lit(rule["id"]))
        .withColumn("rule_name", F.lit(rule["name"]))
        .withColumn("severity", F.lit(rule["severity"]))
        .select(ALERT_COLUMNS)
    )


def count_expression(count: str):
    """Turn 'rows' or 'distinct <column>' from the YAML into a Spark count."""
    if count == "rows":
        return F.count("*")
    if count.startswith("distinct "):
        column = count.removeprefix("distinct ")
        return F.countDistinct(column)
    raise ValueError(f"Unknown count: {count}")


def run_threshold_rule(events: DataFrame, rule: dict) -> DataFrame:
    """Filter -> group per key per time window -> count -> keep counts above the threshold."""
    group_by = rule["group_by"]

    grouped = (
        events.filter(F.expr(rule["filter"]))
        .groupBy(*group_by, F.window("timestamp", rule["window"]))
        .agg(
            count_expression(rule["count"]).alias("count"),
            F.collect_set("ip").alias("ips"),
            F.collect_set("user").alias("users"),
        )
        .filter(F.col("count") > rule["threshold"])
    )

    alerts = grouped.select(
        F.concat_ws(" | ", *group_by).alias("key"),
        F.col("window.start").alias("window_start"),
        F.col("window.end").alias("window_end"),
        F.col("count"),
        # A short sample of what was seen, so a person can judge the alert.
        F.concat(
            F.lit("ips: "), F.concat_ws(", ", F.slice(F.array_sort("ips"), 1, 3)),
            F.lit(" / users: "), F.concat_ws(", ", F.slice(F.array_sort("users"), 1, 5)),
        ).alias("details"),
    )
    return add_rule_info(alerts, rule)


def run_match_rule(events: DataFrame, rule: dict) -> DataFrame:
    """Every event that matches the filter is one alert."""
    alerts = events.filter(F.expr(rule["filter"])).select(
        F.col("ip").alias("key"),
        F.col("timestamp").alias("window_start"),
        F.col("timestamp").alias("window_end"),
        F.lit(1).cast("long").alias("count"),
        F.col("command").alias("details"),
    )
    return add_rule_info(alerts, rule)


def run_rule(events: DataFrame, rule: dict) -> DataFrame:
    """Pick the right function for the rule's type."""
    if rule["type"] == "threshold":
        return run_threshold_rule(events, rule)
    if rule["type"] == "match":
        return run_match_rule(events, rule)
    raise ValueError(f"Rule {rule['id']}: unknown type {rule['type']}")


def run_all_rules(events: DataFrame, rules: list[dict]) -> DataFrame:
    """Run every rule and stack all alerts into one table."""
    results = [run_rule(events, rule) for rule in rules]
    return reduce(DataFrame.unionByName, results)


def save_alerts(alerts: DataFrame, path: str) -> None:
    """Save the alerts as one CSV file (in a folder, the way Spark writes files)."""
    alerts.orderBy("rule_id", "window_start").coalesce(1).write.mode("overwrite").csv(path, header=True)


if __name__ == "__main__":
    spark = get_spark()

    events = spark.read.parquet(EVENTS_PATH)
    rules = load_rules(RULES_PATH)
    print(f"Loaded {len(rules)} rules: {', '.join(r['id'] + ' ' + r['name'] for r in rules)}")

    alerts = run_all_rules(events, rules).cache()
    save_alerts(alerts, ALERTS_PATH)

    print(f"\nTotal alerts: {alerts.count():,}  (saved to {ALERTS_PATH}/)")
    alerts.groupBy("rule_id", "rule_name", "severity").count().orderBy("rule_id").show(truncate=False)

    for rule in rules:
        print(f"Top alerts for {rule['id']} {rule['name']}:")
        (
            alerts.filter(F.col("rule_id") == rule["id"])
            .orderBy(F.desc("count"))
            .select("key", "window_start", "count", "details")
            .show(5, truncate=60)
        )

    spark.stop()
