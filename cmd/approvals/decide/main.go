// Command approvals-decide is the internet-facing Lambda: the email page and Discord.
package main

import (
	"context"
	"log/slog"
	"os"

	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/ssm"

	"github.com/rounakkumarsingh/lagaam/internal/approvalserver"
	"github.com/rounakkumarsingh/lagaam/internal/discord"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	ctx := context.Background()
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		log.Error("load AWS configuration", "error", err.Error())
		os.Exit(1)
	}
	decide := &approvalserver.Decide{
		Store:     approvalserver.DynamoStore{Client: dynamodb.NewFromConfig(cfg), Table: os.Getenv("TABLE_NAME")},
		PublicKey: os.Getenv("DISCORD_PUBLIC_KEY"),
		OwnerID:   os.Getenv("DISCORD_OWNER_ID"),
		Log:       log,
	}
	if channel := os.Getenv("DISCORD_CHANNEL_ID"); channel != "" {
		token, err := approvalserver.Parameter(ctx, ssm.NewFromConfig(cfg), os.Getenv("DISCORD_TOKEN_PARAMETER"))
		if err != nil {
			log.Error("load Discord token; email decisions will not update the message", "error", err.Error())
		} else {
			decide.Bot = discord.Bot{Token: token, Channel: channel}
		}
	}
	lambda.Start(decide.Handle)
}
