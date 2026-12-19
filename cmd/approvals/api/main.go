// Command approvals-api is the Lambda behind the proxy-facing routes.
package main

import (
	"context"
	"log/slog"
	"os"

	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/sesv2"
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
	params := ssm.NewFromConfig(cfg)
	key, err := approvalserver.Parameter(ctx, params, os.Getenv("HMAC_PARAMETER"))
	if err != nil {
		log.Error("load HMAC key", "error", err.Error())
		os.Exit(1)
	}
	api := &approvalserver.API{
		Store: approvalserver.DynamoStore{Client: dynamodb.NewFromConfig(cfg), Table: os.Getenv("TABLE_NAME")},
		Key:   []byte(key),
		Log:   log,
	}
	if channel := os.Getenv("DISCORD_CHANNEL_ID"); channel != "" {
		token, err := approvalserver.Parameter(ctx, params, os.Getenv("DISCORD_TOKEN_PARAMETER"))
		if err != nil {
			log.Error("load Discord token; continuing with email only", "error", err.Error())
		} else {
			api.Bot = discord.Bot{Token: token, Channel: channel}
		}
	}
	if to := os.Getenv("OWNER_EMAIL"); to != "" {
		api.Mail = approvalserver.SESMailer{Client: sesv2.NewFromConfig(cfg), From: to, To: to}
	}
	lambda.Start(api.Handle)
}
