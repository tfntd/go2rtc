// Package agora joins a channel of Agora's video service, as its web client does,
// and negotiates a WebRTC connection with one of its gateways.
//
// The messages follow the PetKit integration for Home Assistant by @Jezza34000
// (MIT License), https://github.com/Jezza34000/homeassistant_petkit
package agora

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"strings"
	"time"
)

const (
	serviceGateway = 11
	serviceTURN    = 26 // not used, but Agora's client always asks for both
	flagGateway    = 4096
)

var lookupURLs = []string{
	"https://webrtc2-ap-web-1.agora.io/api/v2/transpond/webrtc?v=2",
	"https://webrtc2-ap-web-2.agora.io/api/v2/transpond/webrtc?v=2",
	"https://webrtc2-ap-web-3.agora.io/api/v2/transpond/webrtc?v=2",
}

var httpClient = &http.Client{Timeout: 5 * time.Second}

// Config is what is needed to join a channel.
type Config struct {
	AppID   string
	Channel string
	Token   string
	UID     int
	Codec   string // of the video: h264 or h265

	// Encryption between the gateway and the other members of the channel. The
	// gateway needs the key: the media to and from it is plain WebRTC.
	EncryptionMode string // for example aes-128-gcm2; empty for none
	EncryptionKey  string
	EncryptionSalt string // base64

	// For tests. Without them, they are Agora's.
	LookupURLs []string
	GatewayURL func(host string) string
}

type gateway struct {
	host        string // with the port
	fingerprint string // of its certificate, may be empty
	answer      map[string]any
}

type lookupResponse struct {
	EnterTS int64 `json:"enter_ts"`
	OpID    int64 `json:"opid"`
	Bodies  []struct {
		Buffer struct {
			Code   int            `json:"code"`
			Flag   int            `json:"flag"`
			UID    int64          `json:"uid"`
			CID    int64          `json:"cid"`
			CName  string         `json:"cname"`
			Cert   string         `json:"cert"`
			Detail map[string]any `json:"detail"`
			Edges  []struct {
				IP   string `json:"ip"`
				Port int    `json:"port"`
			} `json:"edges_services"`
		} `json:"buffer"`
	} `json:"response_body"`
	Detail map[string]any `json:"detail"`
}

// lookup finds the gateways for the channel.
func lookup(ctx context.Context, cfg *Config) ([]gateway, error) {
	const area = "CN,GLOBAL"
	body, _ := json.Marshal(map[string]any{
		"appid":     cfg.AppID,
		"client_ts": time.Now().UnixMilli(),
		"opid":      rand.Int64N(1e12),
		"sid":       fmt.Sprint(rand.Int32()),
		"request_bodies": []any{map[string]any{
			"uri": 22,
			"buffer": map[string]any{
				"cname":       cfg.Channel,
				"detail":      map[string]string{"6": fmt.Sprint(cfg.UID), "11": area, "17": "1", "22": area},
				"key":         cfg.Token,
				"service_ids": []int{serviceGateway, serviceTURN},
				"uid":         cfg.UID,
			},
		}},
	})

	urls := lookupURLs
	if cfg.LookupURLs != nil {
		urls = cfg.LookupURLs
	}
	var errs []error
	for _, url := range urls {
		gateways, err := lookupAt(ctx, url, body)
		if err == nil {
			return gateways, nil
		}
		errs = append(errs, err)
		if ctx.Err() != nil {
			break
		}
	}
	return nil, fmt.Errorf("agora: no gateway: %w", errors.Join(errs...))
}

func lookupAt(ctx context.Context, url string, request []byte) ([]gateway, error) {
	var form bytes.Buffer
	w := multipart.NewWriter(&form)
	part, _ := w.CreatePart(textproto.MIMEHeader{
		"Content-Disposition": {`form-data; name="request"`},
		"Content-Type":        {"application/json"},
	})
	_, _ = part.Write(request)
	_ = w.Close()

	req, err := http.NewRequestWithContext(ctx, "POST", url, &form)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", w.FormDataContentType())
	res, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	return parseGateways(body)
}

func parseGateways(body []byte) ([]gateway, error) {
	var r lookupResponse
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, err
	}
	code := 0
	for _, item := range r.Bodies {
		b := item.Buffer
		if b.Flag != flagGateway {
			continue
		}
		if b.Code != 0 {
			code = b.Code
			continue
		}
		detail := map[string]any{}
		for _, m := range []map[string]any{r.Detail, b.Detail} {
			for k, v := range m {
				detail[k] = v
			}
		}
		prints, _ := detail["19"].(string)
		fingerprints := strings.Split(prints, ";")

		var list []gateway
		for i, edge := range b.Edges {
			if edge.IP == "" || edge.Port == 0 {
				continue
			}
			g := gateway{
				host: fmt.Sprintf("%s.edge.agora.io:%d", strings.ReplaceAll(edge.IP, ".", "-"), edge.Port),
				answer: map[string]any{
					"code": b.Code, "server_ts": r.EnterTS, "uid": b.UID, "cid": b.CID, "cname": b.CName,
					"detail": detail, "flag": b.Flag, "opid": r.OpID, "cert": b.Cert, "ticket": b.Cert,
				},
			}
			if i < len(fingerprints) {
				g.fingerprint = strings.TrimSpace(fingerprints[i])
			}
			list = append(list, g)
		}
		if len(list) > 0 {
			return list, nil
		}
	}
	return nil, fmt.Errorf("no address in the answer, code %d", code)
}
