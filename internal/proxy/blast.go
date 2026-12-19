package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/rounakkumarsingh/lagaam/internal/approvalapi"
)

const (
	blastTimeout  = 3 * time.Second
	blastMaxReply = 1 << 20
	// blastScanLimit bounds the one page of the item count.
	blastScanLimit = 1000
	unknown        = "unknown"
)

// blastRadius tells the owner what a table deletion would destroy. It only reads, with the
// same role that would do the deleting, and it never blocks the question: whatever it cannot
// find out stays "unknown".
func (s *Server) blastRadius(ctx context.Context, region, table string, ask *approvalapi.Request) {
	ask.ItemCount, ask.SizeBytes = unknown, unknown
	if table == "" {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, blastTimeout)
	defer cancel()

	var described struct {
		Table struct {
			TableArn       string
			ItemCount      *int64
			TableSizeBytes *int64
		}
	}
	if err := s.readTable(ctx, region, "DescribeTable", map[string]any{"TableName": table}, &described); err != nil {
		s.log.Warn("could not describe the table to be deleted", "error", err.Error())
		return
	}
	ask.ARN = described.Table.TableArn

	// DescribeTable's own count and size lag by about six hours, so count what is there now.
	var scanned struct {
		Count            *int64
		LastEvaluatedKey map[string]any
	}
	err := s.readTable(ctx, region, "Scan", map[string]any{"TableName": table, "Select": "COUNT", "Limit": blastScanLimit}, &scanned)
	switch n := described.Table.ItemCount; {
	case err == nil && scanned.Count != nil && len(scanned.LastEvaluatedKey) > 0:
		ask.ItemCount = "at least " + strconv.FormatInt(*scanned.Count, 10)
	case err == nil && scanned.Count != nil:
		ask.ItemCount = strconv.FormatInt(*scanned.Count, 10)
	case n != nil && *n > 0: // a stale zero would read as "empty", so only a positive count is shown
		ask.ItemCount = fmt.Sprintf("about %d (may be 6 hours old)", *n)
	}
	if size := described.Table.TableSizeBytes; size != nil && *size > 0 {
		ask.SizeBytes = fmt.Sprintf("%d bytes (updated about every 6 hours)", *size)
	}
}

// readTable makes one DynamoDB read of Lagaam's own, signed like a forwarded request.
func (s *Server) readTable(ctx context.Context, region, operation string, input, output any) error {
	up, ok := s.cfg.Resolver("dynamodb", region)
	if !ok {
		return errors.New("no DynamoDB endpoint for region " + region)
	}
	body, err := json.Marshal(input)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+up.Host+"/", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.0")
	req.Header.Set("X-Amz-Target", "DynamoDB_20120810."+operation)
	creds, err := s.cfg.Credentials.Retrieve(ctx)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(body)
	if err := s.cfg.Signer.Sign(ctx, req, creds, hex.EncodeToString(sum[:]), "dynamodb", up.Region, s.cfg.Now()); err != nil {
		return err
	}
	resp, err := s.cfg.Transport.RoundTrip(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", operation, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, blastMaxReply)).Decode(output)
}
