from pyspark.sql import DataFrame, SparkSession
from pyspark.sql import functions as F

RAW_PATH = "data/raw/honey_csv/ssh_honey_csv/ssh_attacks_full.csv"
OUTPUT_PATH = "data/processed/events"

# The login message looks like: "Bot entered username: root, password: test"
CREDENTIALS_PATTERN = r"username: (.*?), password: (.*)"


def get_spark() -> SparkSession:
    spark = (
        SparkSession.builder.appName("ssh-log-analyzer")
        .master("local[*]")
        .config("spark.sql.session.timeZone", "UTC")
        .getOrCreate()
    )
    spark.sparkContext.setLogLevel("ERROR")
    return spark


def load_csv(spark: SparkSession, path: str) -> DataFrame:
    return spark.read.csv(path, header=True, multiLine=True, escape='"')


def normalise_columns(df: DataFrame) -> DataFrame:
    return df.select(
        F.try_to_timestamp("timestamp").alias("timestamp"),
        F.col("session_id"),
        # "SSH login" -> "login", "exec_command" stays "exec_command"
        F.regexp_replace(F.lower(F.trim("event_type")), "^ssh ", "").alias("event_type"),
        F.trim("ip").alias("ip"),
        F.expr("try_cast(port AS INT)").alias("port"),
        F.regexp_replace("message", r"^\s+|\s+$", "").alias("message"),
        F.regexp_replace("command", r"^\s+|\s+$", "").alias("command"),
        F.trim("level").alias("level"),
    )


def extract_credentials(df: DataFrame) -> DataFrame:
    is_login = F.col("event_type") == "login"
    user = F.regexp_extract("message", CREDENTIALS_PATTERN, 1)
    password = F.regexp_extract("message", CREDENTIALS_PATTERN, 2)
    return (
        df.withColumn("user", F.when(is_login, user))
        .withColumn("password", F.when(is_login, password))
    )


def clean_events(df: DataFrame) -> DataFrame:
    before = df.count()
    valid = df.dropna(subset=["timestamp", "ip"])
    after_dropna = valid.count()
    unique = valid.dropDuplicates()
    after_dedup = unique.count()

    print(f"Rows read:          {before:,}")
    print(f"Removed (no time/IP): {before - after_dropna:,}")
    print(f"Removed (duplicates): {after_dropna - after_dedup:,}")
    print(f"Rows kept:          {after_dedup:,}")
    return unique


def save_parquet(df: DataFrame, path: str) -> None:
    df.write.mode("overwrite").parquet(path)


def run_ingest(spark: SparkSession, raw_path: str, output_path: str) -> DataFrame:
    raw = load_csv(spark, raw_path)
    events = clean_events(extract_credentials(normalise_columns(raw)))
    save_parquet(events, output_path)
    return events


if __name__ == "__main__":
    spark = get_spark()
    run_ingest(spark, RAW_PATH, OUTPUT_PATH)

    events = spark.read.parquet(OUTPUT_PATH)
    print(f"\nRead back from Parquet: {events.count():,} rows")
    events.groupBy("event_type").count().orderBy(F.desc("count")).show()
    events.filter("event_type = 'login'").select("timestamp", "ip", "user", "password").show(5, truncate=False)
    spark.stop()