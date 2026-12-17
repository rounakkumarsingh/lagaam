# Working log

## 2026-12-17
- Repo initialised; design doc and project instructions committed first. Day 1 goal: `sts get-caller-identity` and `dynamodb list-tables` through the proxy with placeholder keys.
- sigv4: stubs and tests committed first (parse, canonical request, StringToSign, Verify differential vs the SDK signer + mutations). Claude implemented `ParseAuthorization` (lenient on field order and whitespace, strict on everything else) and `StringToSign`; `CanonicalRequest` and `VerifyAt` are left for Rounak. Surprise: the Go SDK signer does not sort values of repeated query keys and does not normalise dot segments, unlike the spec/botocore, so the differential generator avoids both.
