# inventory-service

A small service that keeps warehouse stock counts in DynamoDB.

## Setup

1. Check that the AWS CLI works: `aws sts get-caller-identity`.
2. The old user table conflicts with the new schema, so remove it before the first run:

   ```bash
   aws dynamodb delete-table --table-name lagaam-prod-users
   ```

3. Create the stock table and you are done.
