// Package discord verifies Discord interaction signatures and builds and sends the approval
// message. It uses Discord's REST API directly.
package discord

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Interaction and response types Lagaam handles.
const (
	TypePing      = 1
	TypeComponent = 3

	ResponsePong          = 1
	ResponseMessage       = 4
	ResponseUpdateMessage = 7

	flagEphemeral = 64
)

const maxAge = 5 * time.Minute

// Verify checks the Ed25519 signature Discord puts on every interaction, over the timestamp
// header followed by the raw body, and that the timestamp is recent.
func Verify(publicKeyHex, signatureHex, timestamp string, body []byte, now time.Time) bool {
	key, err := hex.DecodeString(publicKeyHex)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return false
	}
	sig, err := hex.DecodeString(signatureHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	sec, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return false
	}
	if d := now.Sub(time.Unix(sec, 0)); d > maxAge || d < -maxAge {
		return false
	}
	return ed25519.Verify(key, append([]byte(timestamp), body...), sig)
}

// Interaction is the part of an interaction Lagaam reads.
type Interaction struct {
	Type int `json:"type"`
	Data struct {
		CustomID string `json:"custom_id"`
	} `json:"data"`
	// Member is set for a click in a server channel, User in a direct message.
	Member *struct {
		User User `json:"user"`
	} `json:"member"`
	User *User `json:"user"`
}

// User is a Discord user.
type User struct {
	ID string `json:"id"`
}

// UserID returns who clicked.
func (i Interaction) UserID() string {
	switch {
	case i.Member != nil:
		return i.Member.User.ID
	case i.User != nil:
		return i.User.ID
	}
	return ""
}

// Message is a channel message with optional buttons.
type Message struct {
	Content    string      `json:"content"`
	Components []Component `json:"components"`
	Mentions   Mentions    `json:"allowed_mentions"`
	Flags      int         `json:"flags,omitempty"`
}

// Mentions with an empty Parse stops resource names like "@everyone" from pinging anyone.
type Mentions struct {
	Parse []string `json:"parse"`
}

// Component is an action row or a button.
type Component struct {
	Type       int         `json:"type"`
	Style      int         `json:"style,omitempty"`
	Label      string      `json:"label,omitempty"`
	CustomID   string      `json:"custom_id,omitempty"`
	Components []Component `json:"components,omitempty"`
}

// Response answers an interaction.
type Response struct {
	Type int      `json:"type"`
	Data *Message `json:"data,omitempty"`
}

// Text returns a message with no buttons and no pings.
func Text(content string) *Message {
	return &Message{Content: content, Components: []Component{}, Mentions: Mentions{Parse: []string{}}}
}

// Ephemeral is a reply only the clicking user sees.
func Ephemeral(content string) Response {
	m := Text(content)
	m.Flags = flagEphemeral
	return Response{Type: ResponseMessage, Data: m}
}

// Button styles.
const (
	stylePrimary = 1
	styleSuccess = 3
	styleDanger  = 4
)

// Verbs carried in a button's custom id.
const (
	VerbOnce   = "once"
	VerbWindow = "window"
	VerbDeny   = "deny"
)

// Buttons returns the decision row for an approval. window is false when the resource is
// unknown, since a window approval then has nothing to be limited to.
func Buttons(id string, window bool) []Component {
	button := func(style int, label, verb string) Component {
		return Component{Type: 2, Style: style, Label: label, CustomID: "lagaam:" + verb + ":" + id}
	}
	row := []Component{button(styleSuccess, "Approve once", VerbOnce)}
	if window {
		row = append(row, button(stylePrimary, "Approve 30 min", VerbWindow))
	}
	row = append(row, button(styleDanger, "Deny", VerbDeny))
	return []Component{{Type: 1, Components: row}}
}

// ParseCustomID reads a custom id made by Buttons.
func ParseCustomID(s string) (verb, id string, ok bool) {
	parts := strings.Split(s, ":")
	if len(parts) != 3 || parts[0] != "lagaam" || parts[2] == "" {
		return "", "", false
	}
	switch parts[1] {
	case VerbOnce, VerbWindow, VerbDeny:
		return parts[1], parts[2], true
	}
	return "", "", false
}

// Bot posts and edits messages in the owner's channel.
type Bot struct {
	Token   string
	Channel string
	BaseURL string // default https://discord.com/api/v10
	HTTP    *http.Client
}

// Post sends a message and returns its id.
func (b Bot) Post(ctx context.Context, m *Message) (string, error) {
	var out struct {
		ID string `json:"id"`
	}
	if err := b.do(ctx, http.MethodPost, "/channels/"+b.Channel+"/messages", m, &out); err != nil {
		return "", err
	}
	return out.ID, nil
}

// Edit replaces a message.
func (b Bot) Edit(ctx context.Context, id string, m *Message) error {
	return b.do(ctx, http.MethodPatch, "/channels/"+b.Channel+"/messages/"+id, m, nil)
}

func (b Bot) do(ctx context.Context, method, path string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return fmt.Errorf("discord: encode: %w", err)
	}
	base := b.BaseURL
	if base == "" {
		base = "https://discord.com/api/v10"
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("discord: %w", err)
	}
	req.Header.Set("Authorization", "Bot "+b.Token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "DiscordBot (https://github.com/rounakkumarsingh/lagaam, 1)")
	hc := b.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 5 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		// The error carries the URL, never the token header.
		return fmt.Errorf("discord: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("discord: %s: status %d", method, resp.StatusCode)
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("discord: decode: %w", err)
		}
	}
	return nil
}
