"""Quick manual connectivity check for REDIS_URL from the environment."""

import os
import sys
import redis


def main() -> int:
    redis_url = os.environ.get("REDIS_URL", "").strip()
    if not redis_url:
        print("FAILED: REDIS_URL environment variable is not set.", file=sys.stderr)
        return 1
    try:
        client = redis.from_url(redis_url, socket_connect_timeout=3, socket_timeout=3)
        client.ping()
        print("SUCCESS: Connected to Redis!")
        return 0
    except Exception as exc:
        print(f"FAILED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
