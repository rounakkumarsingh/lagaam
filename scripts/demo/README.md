# Demo resources. Rounak runs these himself.

`AWS_PROFILE=lagaam-admin scripts/demo/setup` creates `lagaam-prod-users` (50 items) and
`lagaam-scratch-uploads` (5 items); `scripts/demo/teardown` deletes them. Both refuse any
account but 283639680777 and touch only tables tagged `Project=lagaam`.
