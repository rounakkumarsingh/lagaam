#!/usr/bin/env python3
"""Ten read-only boto3 calls, run inside `lagaam run --record` by scripts/fixtures.sh.

Every call is wrapped so a failure (expected for services Lagaam does not forward yet) never
stops the run: the request is recorded before the proxy refuses it, and that is the point.
Requires boto3 with AWS_ENDPOINT_URL support (1.28 or newer): pip install boto3
"""
import os
import sys

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

TABLE = "lagaam-fixture-nonexistent"
BUCKET = "lagaam-fixture-nonexistent"

CALLS = [
    ("sts", "get_caller_identity", {}),
    ("dynamodb", "list_tables", {}),
    ("dynamodb", "describe_table", {"TableName": TABLE}),
    ("s3", "list_buckets", {}),
    ("s3", "list_objects_v2", {"Bucket": BUCKET, "MaxKeys": 1}),
    ("s3", "head_bucket", {"Bucket": BUCKET}),
    ("ec2", "describe_instances", {}),
    ("ec2", "describe_regions", {}),
    ("iam", "list_users", {}),
    ("iam", "get_account_summary", {}),
]


def main() -> int:
    endpoint = os.environ.get("AWS_ENDPOINT_URL", "")
    if not endpoint:
        print("AWS_ENDPOINT_URL is not set: run this through `lagaam run`, not directly.", file=sys.stderr)
        return 1

    import botocore

    print(f"boto3 {boto3.__version__}, botocore {botocore.__version__}, endpoint {endpoint}")
    config = Config(
        retries={"max_attempts": 1, "mode": "standard"},  # a retry would record the request twice
        connect_timeout=10,
        read_timeout=30,
    )
    session = boto3.session.Session()
    clients = {}
    ok = failed = 0

    for i, (service, operation, kwargs) in enumerate(CALLS, 1):
        label = f"[{i:02d}/{len(CALLS)}] {service}.{operation}"
        try:
            if service not in clients:
                clients[service] = session.client(service, config=config)
            client = clients[service]
            # An old boto3 ignores AWS_ENDPOINT_URL and would talk to AWS directly with the
            # placeholder key. Refuse to send anything in that case.
            if not client.meta.endpoint_url.startswith(endpoint.rstrip("/")):
                print(f"{label:<40} SKIPPED: boto3 ignored AWS_ENDPOINT_URL ({client.meta.endpoint_url}); upgrade boto3")
                failed += 1
                continue
            getattr(client, operation)(**kwargs)
            ok += 1
            print(f"{label:<40} ok")
        except ClientError as err:
            failed += 1
            code = err.response.get("Error", {}).get("Code", "?")
            message = err.response.get("Error", {}).get("Message", "")[:100]
            print(f"{label:<40} {code}: {message}")
        except (BotoCoreError, OSError) as err:
            failed += 1
            print(f"{label:<40} {type(err).__name__}: {str(err)[:100]}")

    print(f"\nboto3: {ok} succeeded, {failed} failed (failures are expected for services not forwarded yet)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
