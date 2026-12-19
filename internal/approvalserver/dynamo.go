package approvalserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"github.com/rounakkumarsingh/lagaam/internal/approvalapi"
)

// keepFor is how long after expiry the TTL attribute removes a row.
const keepFor = 7 * 24 * time.Hour

// DynamoAPI is the part of the DynamoDB client the store uses.
type DynamoAPI interface {
	PutItem(context.Context, *dynamodb.PutItemInput, ...func(*dynamodb.Options)) (*dynamodb.PutItemOutput, error)
	GetItem(context.Context, *dynamodb.GetItemInput, ...func(*dynamodb.Options)) (*dynamodb.GetItemOutput, error)
	UpdateItem(context.Context, *dynamodb.UpdateItemInput, ...func(*dynamodb.Options)) (*dynamodb.UpdateItemOutput, error)
}

// DynamoStore is the Store backed by the approvals table (partition key "id").
type DynamoStore struct {
	Client DynamoAPI
	Table  string
}

func str(s string) types.AttributeValue { return &types.AttributeValueMemberS{Value: s} }

func num(n int64) types.AttributeValue {
	return &types.AttributeValueMemberN{Value: strconv.FormatInt(n, 10)}
}

func key(id string) map[string]types.AttributeValue {
	return map[string]types.AttributeValue{"id": str(id)}
}

// Create implements Store.
func (s DynamoStore) Create(ctx context.Context, r Record) error {
	req, err := json.Marshal(r.Request)
	if err != nil {
		return fmt.Errorf("approvalserver: encode request: %w", err)
	}
	_, err = s.Client.PutItem(ctx, &dynamodb.PutItemInput{
		TableName:           aws.String(s.Table),
		ConditionExpression: aws.String("attribute_not_exists(id)"),
		Item: map[string]types.AttributeValue{
			"id":         str(r.ID),
			"request":    str(string(req)),
			"status":     str(r.Status),
			"token_hash": str(r.TokenHash),
			"expires_at": num(r.ExpiresAt.Unix()),
			"ttl":        num(r.ExpiresAt.Add(keepFor).Unix()),
		},
	})
	if err != nil {
		return fmt.Errorf("approvalserver: put item: %w", err)
	}
	return nil
}

// Get implements Store.
func (s DynamoStore) Get(ctx context.Context, id string) (Record, error) {
	out, err := s.Client.GetItem(ctx, &dynamodb.GetItemInput{
		TableName: aws.String(s.Table), Key: key(id), ConsistentRead: aws.Bool(true),
	})
	if err != nil {
		return Record{}, fmt.Errorf("approvalserver: get item: %w", err)
	}
	if len(out.Item) == 0 {
		return Record{}, ErrNotFound
	}
	return decodeItem(out.Item)
}

// Decide implements Store with a conditional write, so of two taps only one lands.
func (s DynamoStore) Decide(ctx context.Context, id, status, scope, by string, now time.Time) (Record, error) {
	out, err := s.Client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:           aws.String(s.Table),
		Key:                 key(id),
		UpdateExpression:    aws.String("SET #s = :status, #c = :scope, decided_by = :by"),
		ConditionExpression: aws.String("#s = :pending AND expires_at > :now"),
		ExpressionAttributeNames: map[string]string{
			"#s": "status", // reserved words
			"#c": "scope",
		},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":status": str(status), ":scope": str(scope), ":by": str(by),
			":pending": str(approvalapi.StatusPending), ":now": num(now.Unix()),
		},
		ReturnValues: types.ReturnValueAllNew,
	})
	var failed *types.ConditionalCheckFailedException
	if errors.As(err, &failed) {
		r, gerr := s.Get(ctx, id)
		if gerr != nil {
			return Record{}, gerr
		}
		return r, ErrDecided
	}
	if err != nil {
		return Record{}, fmt.Errorf("approvalserver: update item: %w", err)
	}
	return decodeItem(out.Attributes)
}

// SetMessage implements Store.
func (s DynamoStore) SetMessage(ctx context.Context, id, messageID string) error {
	_, err := s.Client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:                 aws.String(s.Table),
		Key:                       key(id),
		UpdateExpression:          aws.String("SET message_id = :m"),
		ConditionExpression:       aws.String("attribute_exists(id)"),
		ExpressionAttributeValues: map[string]types.AttributeValue{":m": str(messageID)},
	})
	if err != nil {
		return fmt.Errorf("approvalserver: update item: %w", err)
	}
	return nil
}

func decodeItem(item map[string]types.AttributeValue) (Record, error) {
	s := func(name string) string {
		if v, ok := item[name].(*types.AttributeValueMemberS); ok {
			return v.Value
		}
		return ""
	}
	r := Record{ID: s("id"), Status: s("status"), Scope: s("scope"), DecidedBy: s("decided_by"),
		TokenHash: s("token_hash"), MessageID: s("message_id")}
	if v, ok := item["expires_at"].(*types.AttributeValueMemberN); ok {
		sec, err := strconv.ParseInt(v.Value, 10, 64)
		if err != nil {
			return Record{}, fmt.Errorf("approvalserver: bad expires_at: %w", err)
		}
		r.ExpiresAt = time.Unix(sec, 0)
	}
	if err := json.Unmarshal([]byte(s("request")), &r.Request); err != nil {
		return Record{}, fmt.Errorf("approvalserver: bad stored request: %w", err)
	}
	return r, nil
}
