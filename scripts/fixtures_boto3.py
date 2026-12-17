#!/usr/bin/env python3
"""boto3 calls run inside `lagaam run --record` by scripts/fixtures.sh.

The default set is ten read-only calls. `--set rest` adds S3 and Lambda calls, writes and
deletes included; fixtures.sh only runs that set under `--protect '*'`, so the proxy refuses
every one of them after recording it and none reaches AWS.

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


FILE = b"lagaam fixture body"
FN = "lagaam-fixture-nonexistent"
KEY = "dir/key.txt"
ROLE = "arn:aws:iam::123456789012:role/lagaam-fixture"
COPY = {"Bucket": BUCKET, "Key": "dir/other.txt"}

CALLS_REST = [
    ("s3", "list_objects", {"Bucket": BUCKET}),
    ("s3", "list_objects_v2", {"Bucket": BUCKET, "Prefix": "dir/", "Delimiter": "/"}),
    ("s3", "head_object", {"Bucket": BUCKET, "Key": KEY}),
    ("s3", "get_object", {"Bucket": BUCKET, "Key": KEY}),
    ("s3", "put_object", {"Bucket": BUCKET, "Key": KEY, "Body": FILE}),
    ("s3", "copy_object", {"Bucket": BUCKET, "Key": KEY, "CopySource": COPY}),
    ("s3", "delete_object", {"Bucket": BUCKET, "Key": KEY}),
    ("s3", "delete_objects", {"Bucket": BUCKET, "Delete": {"Objects": [{"Key": "a"}, {"Key": "b"}]}}),
    ("s3", "create_multipart_upload", {"Bucket": BUCKET, "Key": KEY}),
    ("s3", "upload_part", {"Bucket": BUCKET, "Key": KEY, "UploadId": "uid", "PartNumber": 1, "Body": FILE}),
    ("s3", "upload_part_copy", {"Bucket": BUCKET, "Key": KEY, "UploadId": "uid", "PartNumber": 1, "CopySource": COPY}),
    ("s3", "list_parts", {"Bucket": BUCKET, "Key": KEY, "UploadId": "uid"}),
    ("s3", "abort_multipart_upload", {"Bucket": BUCKET, "Key": KEY, "UploadId": "uid"}),
    ("s3", "put_bucket_tagging", {"Bucket": BUCKET, "Tagging": {"TagSet": [{"Key": "a", "Value": "b"}]}}),
    ("s3", "create_bucket", {"Bucket": BUCKET, "CreateBucketConfiguration": {"LocationConstraint": "ap-south-1"}}),
    ("s3", "delete_bucket", {"Bucket": BUCKET}),
    ("lambda", "list_functions", {}),
    ("lambda", "get_function", {"FunctionName": FN}),
    ("lambda", "invoke", {"FunctionName": FN, "Payload": b"{}"}),
    ("lambda", "create_function", {"FunctionName": FN, "Role": ROLE, "Runtime": "python3.12", "Handler": "a.b", "Code": {"ZipFile": FILE}}),
    ("lambda", "delete_function", {"FunctionName": FN}),
    ("lambda", "add_permission", {"FunctionName": FN, "StatementId": "s1", "Action": "lambda:InvokeFunction", "Principal": "s3.amazonaws.com"}),
    ("lambda", "list_layers", {}),
    ("lambda", "get_account_settings", {}),
]


def main() -> int:
    rest = "--set" in sys.argv and sys.argv[sys.argv.index("--set") + 1 :][:1] == ["rest"]
    calls = CALLS_REST if rest else CALLS
    endpoint = os.environ.get("AWS_ENDPOINT_URL", "")
    if not endpoint:
        print("AWS_ENDPOINT_URL is not set: run this through `lagaam run`, not directly.", file=sys.stderr)
        return 1

    import botocore

    print(f"boto3 {boto3.__version__}, botocore {botocore.__version__}, endpoint {endpoint}")
    kwargs = {}
    if rest:
        # The default checksum makes uploads aws-chunked (STREAMING-*), which the proxy refuses
        # before it classifies, so such requests would never be recorded.
        kwargs = {"request_checksum_calculation": "when_required", "response_checksum_validation": "when_required"}
    config = Config(
        retries={"max_attempts": 1, "mode": "standard"},  # a retry would record the request twice
        connect_timeout=10,
        read_timeout=30,
        **kwargs,
    )
    session = boto3.session.Session()
    clients = {}
    ok = failed = 0

    for i, (service, operation, params) in enumerate(calls, 1):
        label = f"[{i:02d}/{len(calls)}] {service}.{operation}"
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
            getattr(client, operation)(**params)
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
