package agora

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/pion/sdp/v3"
)

const (
	sdkVersion   = "4.24.0"
	userAgent    = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
	pingEvery    = 3 * time.Second
	readTimeout  = 20 * time.Second // the gateway answers each ping
	writeTimeout = 5 * time.Second
	joinTimeout  = 15 * time.Second
)

// Agora's public key, with which clients hand the channel's key to the gateway.
const gatewayKey = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDCMnXAHkKIGAM+x4N22gCI+WyuSTM9ztkT3uYslTT2PuKmZfPzhH6kVdO7PTjGCOZn" +
	"Asyb3oTtWat0KcxQ4jxvqQV+HvYl3iI1Yd4vl2c3qRMJPLtRDfNxa2Mcxgq7e9aEUibzdd0st+OJAy3tOj/Y0aVyxQiYDz3vqa6bP29adwIDAQAB"

var dialer = &websocket.Dialer{HandshakeTimeout: 10 * time.Second, EnableCompression: true}

// Event is a message of the gateway, such as on_user_offline.
type Event struct {
	Type    string
	Message json.RawMessage
}

// UID is the member of the channel that the event is about, or 0.
func (e Event) UID() int {
	var m struct {
		UID int `json:"uid"`
	}
	_ = json.Unmarshal(e.Message, &m)
	return m.UID
}

// Client is the connection that controls a session. Closing it ends the session.
type Client struct {
	// Events has the gateway's messages. It is closed when the connection ends,
	// and must be read until then.
	Events <-chan Event

	codec   string
	ws      *websocket.Conn
	writeMu sync.Mutex
	offer   *sdp.SessionDescription
	remote  *ortc
	started time.Time

	done chan struct{}
	once sync.Once
	mu   sync.Mutex
	err  error
}

type message struct {
	ID      string          `json:"_id"`
	Type    string          `json:"_type"`
	Result  string          `json:"_result"`
	Message json.RawMessage `json:"_message"`
}

// Dial joins the channel. The offer must be complete, and only receive. Answer then
// gives the answer to it.
func Dial(ctx context.Context, cfg *Config, offer string) (*Client, error) {
	local, sd, err := parseOffer(offer)
	if err != nil {
		return nil, err
	}
	gateways, err := lookup(ctx, cfg)
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, g := range gateways {
		c, err := join(ctx, cfg, g, local, sd)
		if err == nil {
			return c, nil
		}
		errs = append(errs, err)
		if ctx.Err() != nil {
			break
		}
	}
	return nil, fmt.Errorf("agora: can't join: %w", errors.Join(errs...))
}

func join(ctx context.Context, cfg *Config, g gateway, local *ortc, offer *sdp.SessionDescription) (*Client, error) {
	request, err := joinRequest(cfg, g, local)
	if err != nil {
		return nil, err
	}
	url := "wss://" + g.host
	if cfg.GatewayURL != nil {
		url = cfg.GatewayURL(g.host)
	}
	ws, _, err := dialer.DialContext(ctx, url, nil)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = ws.Close() })
	defer stop()

	c := &Client{codec: cfg.Codec, ws: ws, offer: offer, started: time.Now(), done: make(chan struct{})}
	id, err := c.send("join_v3", request)
	if err != nil {
		_ = ws.Close()
		return nil, err
	}
	_ = ws.SetReadDeadline(time.Now().Add(joinTimeout))
	var early []Event // before the answer
	for {
		var m message
		if err = ws.ReadJSON(&m); err != nil {
			_ = ws.Close()
			return nil, err
		}
		if m.ID != id || m.Result == "" {
			if m.Type != "" {
				early = append(early, Event{m.Type, m.Message})
			}
			continue
		}
		if m.Result != "success" {
			_ = ws.Close()
			return nil, fmt.Errorf("the gateway refused: %s", reason(m.Message))
		}
		var answer struct {
			ORTC *ortc `json:"ortc"`
		}
		if err = json.Unmarshal(m.Message, &answer); err != nil || answer.ORTC == nil {
			_ = ws.Close()
			return nil, errors.New("the gateway's answer has no connection")
		}
		c.remote = answer.ORTC
		if len(c.remote.DTLS.Fingerprints) == 0 && g.fingerprint != "" {
			hash, value, ok := strings.Cut(g.fingerprint, " ")
			if !ok {
				hash, value = "sha-256", g.fingerprint
			}
			c.remote.DTLS.Fingerprints = []fingerprint{{Hash: hash, Value: value}}
		}
		early = append(early, published(m.Message)...)
		break
	}

	events := make(chan Event)
	c.Events = events
	go c.read(events, early)
	go c.ping()
	return c, nil
}

// reason is a refusal's code and text. The rest of the message isn't told: it could
// have a token.
func reason(b json.RawMessage) string {
	var m struct {
		Code  any    `json:"code"`
		Error string `json:"error"`
	}
	_ = json.Unmarshal(b, &m)
	return fmt.Sprintf("code %v %s", m.Code, m.Error)
}

func joinRequest(cfg *Config, g gateway, local *ortc) (map[string]any, error) {
	m := map[string]any{
		"p2p_id":              1,
		"session_id":          strings.ToUpper(randomHex(16)),
		"app_id":              cfg.AppID,
		"channel_key":         cfg.Token,
		"channel_name":        cfg.Channel,
		"sdk_version":         sdkVersion,
		"browser":             userAgent,
		"process_id":          "process-" + randomHex(4) + "-" + randomHex(2) + "-" + randomHex(2) + "-" + randomHex(2) + "-" + randomHex(6),
		"mode":                "rtc",
		"codec":               cfg.Codec,
		"role":                "host", // others may not send messages to the channel
		"has_changed_gateway": false,
		"ap_response":         g.answer,
		"extend":              "",
		"details":             map[string]any{},
		"features":            map[string]any{"rejoin": true},
		"attributes": map[string]any{"userAttributes": map[string]any{
			"enableAudioMetadata":          false,
			"enableAudioPts":               false,
			"enablePublishedUserList":      true,
			"maxSubscription":              50,
			"enableUserLicenseCheck":       true,
			"enableRTX":                    true,
			"enableInstantVideo":           false,
			"enableDataStream2":            false,
			"enableAutFeedback":            true,
			"enableUserAutoRebalanceCheck": true,
			"enableXR":                     true,
			"enableLossbasedBwe":           true,
			"enableAutCC":                  true,
			"enablePreallocPC":             false,
			"enablePubTWCC":                false,
			"enableSubTWCC":                true,
			"enablePubRTX":                 true,
			"enableSubRTX":                 true,
		}},
		"join_ts": time.Now().UnixMilli(),
		"ortc":    local,
	}
	if cfg.EncryptionMode != "" {
		secret, err := sealKey(cfg.EncryptionKey)
		if err != nil {
			return nil, err
		}
		m["aes_mode"] = cfg.EncryptionMode
		m["aes_secret"] = secret
		m["aes_encrypt"] = true
		if cfg.EncryptionSalt != "" {
			m["aes_salt"] = cfg.EncryptionSalt
		}
	}
	return m, nil
}

func sealKey(key string) (string, error) {
	der, err := base64.StdEncoding.DecodeString(gatewayKey)
	if err != nil {
		return "", err
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return "", err
	}
	public, ok := parsed.(*rsa.PublicKey)
	if !ok {
		return "", errors.New("agora: not an RSA key")
	}
	sealed, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, public, []byte(key), nil)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sealed), nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (c *Client) read(events chan<- Event, early []Event) {
	defer close(events)
	for _, e := range early {
		select {
		case events <- e:
		case <-c.done:
			return
		}
	}
	for {
		_ = c.ws.SetReadDeadline(time.Now().Add(readTimeout))
		_, b, err := c.ws.ReadMessage()
		if err != nil {
			c.fail(fmt.Errorf("agora: connection to the gateway lost: %w", err))
			return
		}
		var m message
		if json.Unmarshal(b, &m) != nil || m.Type == "" {
			continue // for example the answer to a ping
		}
		select {
		case events <- Event{m.Type, m.Message}:
		case <-c.done:
			return
		}
	}
}

func (c *Client) ping() {
	tick := time.NewTicker(pingEvery)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			if err := c.Send("ping", nil); err != nil {
				c.fail(err)
				return
			}
		case <-c.done:
			return
		}
	}
}

func (c *Client) fail(err error) {
	c.mu.Lock()
	if c.err == nil {
		c.err = err
	}
	c.mu.Unlock()
	c.once.Do(func() {
		close(c.done)
		_ = c.ws.Close()
	})
}

// Err tells why the connection ended.
func (c *Client) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// Close leaves the channel.
func (c *Client) Close() error {
	_ = c.Send("leave", nil)
	c.fail(errors.New("agora: closed"))
	return nil
}

// Send sends a message without waiting for the answer.
func (c *Client) Send(kind string, content any) error {
	_, err := c.send(kind, content)
	return err
}

func (c *Client) send(kind string, content any) (string, error) {
	m := map[string]any{"_id": randomHex(3), "_type": kind}
	if content != nil {
		m["_message"] = content
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.ws.SetWriteDeadline(time.Now().Add(writeTimeout))
	return m["_id"].(string), c.ws.WriteJSON(m)
}

// Tell sends data to all members of the channel.
func (c *Client) Tell(data []byte) error {
	return c.Send("data_stream", map[string]any{
		"payload": base64.StdEncoding.EncodeToString(data), "syncWithAudio": false, "sendTs": time.Since(c.started).Milliseconds(),
	})
}

// Renew replaces the token before it expires.
func (c *Client) Renew(token string) error {
	return c.Send("renew_token", map[string]any{"token": token})
}

// Subscribe asks for a stream.
func (c *Client) Subscribe(s Stream) error {
	return c.Send("subscribe", map[string]any{
		"stream_id": s.UID, "stream_type": s.Kind, "mode": "rtc", "codec": c.codec, "p2p_id": 1,
		"twcc": true, "rtx": true, "extend": "", "ssrcId": s.SSRC,
	})
}

// KeepBest tells the gateway never to give a smaller video instead.
func (c *Client) KeepBest(uid int) error {
	if err := c.Send("set_fallback_option", map[string]any{"stream_id": uid, "fallback_type": 0}); err != nil {
		return err
	}
	return c.Send("switch_video_stream", map[string]any{"stream_id": uid, "stream_type": 0})
}

// Answer is the SDP answer. The connection can begin without streams; the answer
// with them is then for a new negotiation on this side only.
func (c *Client) Answer(streams []Stream) (string, error) {
	return buildAnswer(c.offer, c.remote, streams)
}

// ParseStream reads an on_add_video_stream or on_add_audio_stream event.
func ParseStream(e Event) (Stream, bool) {
	var m struct {
		UID   int    `json:"uid"`
		SSRC  uint32 `json:"ssrcId"`
		RTX   uint32 `json:"rtxSsrcId"`
		CName string `json:"cname"`
	}
	kind := ""
	switch e.Type {
	case "on_add_video_stream":
		kind = "video"
	case "on_add_audio_stream":
		kind = "audio"
	}
	if kind == "" || json.Unmarshal(e.Message, &m) != nil || m.UID == 0 || m.SSRC == 0 {
		return Stream{}, false
	}
	return Stream{Kind: kind, UID: m.UID, SSRC: m.SSRC, RTX: m.RTX, CName: m.CName}, true
}

// published finds the streams that were there before we joined. The gateway may list
// them anywhere in its answer.
func published(answer json.RawMessage) (events []Event) {
	var visit func(v any)
	visit = func(v any) {
		switch v := v.(type) {
		case []any:
			for _, item := range v {
				visit(item)
			}
		case map[string]any:
			if v["uid"] != nil && v["ssrcId"] != nil {
				kind := ""
				switch {
				case v["video"] == true || v["stream_type"] == "video" || v["type"] == "video" || v["rtxSsrcId"] != nil:
					kind = "on_add_video_stream"
				case v["audio"] == true || v["stream_type"] == "audio" || v["type"] == "audio":
					kind = "on_add_audio_stream"
				}
				if b, err := json.Marshal(v); err == nil && kind != "" {
					events = append(events, Event{kind, b})
				}
			}
			for _, item := range v {
				visit(item)
			}
		}
	}
	var v any
	if json.Unmarshal(answer, &v) == nil {
		visit(v)
	}
	return events
}
