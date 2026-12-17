# Vendored Smithy models

AWS's published service models, used by `go generate` (tools/gen) to build the REST routers.
They are data, not code, and are vendored unmodified so `make gen` works offline and the
diff of a regeneration is exactly what the generator read.

Source: <https://github.com/aws/api-models-aws> (Apache License 2.0).

| File | Source path | Commit | SHA-256 |
| --- | --- | --- | --- |
| `s3-2006-03-01.json` | `models/s3/service/2006-03-01/s3-2006-03-01.json` | `a9108237cbd60de04f78683a4b17bc8908a259d6` (2026-12-14) | `1e10ed99d1ae61dac51ba16cb1159b94284aa20d2ff6783a53bc49e74cb2bfb5` |
| `lambda-2015-03-31.json` | `models/lambda/service/2015-03-31/lambda-2015-03-31.json` | `94d1c4f606b1c030d04410d6615f4d2f3afff085` (2026-12-16) | `75228807ee5eaa1396208280f79e2c433ac0398797b153bef7e560e2e41dc8a7` |

To update a model: download the file at the new commit, replace it, update this table, run
`make gen`, and review the diff of the generated routes.
