package wyze

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"strings"
	"time"
)

// Some newer cameras, such as Wyze Cam Pan v4, can't be reached on the local network.
// They send their video through the servers of Agora. Wyze calls that lake.
//
// How it works was found out by ClaudeWyze4Sln (MIT License), whose provisioning
// this follows: https://github.com/alphabin/ClaudeWyze4Sln

// ProviderLake is in Camera.Providers of such a camera.
const ProviderLake = "lake"

// The identity of Wyze's web app. It's in its public code.
const (
	webAppID       = "strv_e7f78e9e7738dc50"
	webSecret      = "gbJojEBViLklgwyyDikx5ztSvKBXI5oU"
	webInfoStreams = "wyze_web_2.3.1"
	webInfoConnect = "wyze_web_3.3.5"
)

// tests replace these
var (
	baseURLWeb  = "https://app.wyzecam.com"
	baseURLCore = "https://app-core.cloud.wyze.com"
)

const lakeTokenTime = time.Hour

// LakeSession is what is needed to get the video of one camera.
type LakeSession struct {
	AppID     string
	Channel   string
	Token     string
	UID       int // ours
	DeviceUID int // the camera's
	Mode      int // of the encryption: 7 or 8
	Key       string
	Salt      string // base64
	UserID    string // of the Wyze account
}

// LakeSession prepares the camera to be watched. The camera joins its channel then.
func (c *Cloud) LakeSession(mac, model string) (*LakeSession, error) {
	userID, err := c.userID()
	if err != nil {
		return nil, err
	}
	var streams []struct {
		Params struct {
			Channel string `json:"channel"`
			Mode    int    `json:"encryption_mode"`
			Key     string `json:"encryption_key"`
			Salt    string `json:"encryption_salt"`
		} `json:"params"`
	}
	err = c.webCall(baseURLWeb+"/app/v4/camera/get-streams", webInfoStreams, map[string]any{
		"device_list": []any{map[string]any{
			"device_id": mac, "device_model": model, "provider": ProviderLake, "parameters": map[string]any{"use_trickle": true},
		}},
		"nonce": time.Now().UnixMilli(),
	}, &streams)
	if err != nil {
		return nil, err
	}
	if len(streams) == 0 || streams[0].Params.Channel == "" {
		return nil, errors.New("wyze: lake: no channel for this camera")
	}
	p := streams[0].Params
	s := &LakeSession{Channel: p.Channel, Mode: p.Mode, UserID: userID}
	if p.Key != "" {
		if s.Key, err = unwrap(p.Key, c.tokens.Access); err != nil {
			return nil, err
		}
	}
	if p.Salt != "" {
		if s.Salt, err = unwrap(p.Salt, c.tokens.Access); err != nil {
			return nil, err
		}
	}

	var conn struct {
		AppID     string `json:"app_id"`
		UID       int    `json:"uid"`
		DeviceUID int    `json:"device_uid"`
		Token     string `json:"rtc_token"`
	}
	uid := 10000 + rand.IntN(90000) // two viewers with the same one throw each other out
	err = c.webCall(baseURLWeb+"/app/v4/wcsa/create-connection", webInfoConnect, map[string]any{
		"nonce": time.Now().UnixMilli(), "device_id": mac, "device_model": model,
		"mode": 3, "uid": uid, "expire_time": int(lakeTokenTime.Seconds()), "resolution": 2,
	}, &conn)
	if err != nil {
		return nil, err
	}
	if conn.AppID == "" || conn.Token == "" {
		return nil, errors.New("wyze: lake: no connection for this camera")
	}
	s.AppID, s.Token, s.UID, s.DeviceUID = conn.AppID, conn.Token, conn.UID, conn.DeviceUID
	if s.UID == 0 {
		s.UID = uid
	}
	if s.DeviceUID == 0 {
		s.DeviceUID = 1
	}
	return s, nil
}

// RenewLake returns a new token for a session that goes on.
func (c *Cloud) RenewLake(mac, model string, uid int) (string, error) {
	var data struct {
		Token string `json:"rtc_token"`
	}
	err := c.webCall(baseURLWeb+"/app/v4/wcsa/renew-token", webInfoConnect, map[string]any{
		"nonce": time.Now().UnixMilli(), "device_id": mac, "device_model": model, "uid": uid, "expire_time": int(lakeTokenTime.Seconds()),
	}, &data)
	if err == nil && data.Token == "" {
		err = errors.New("wyze: lake: no new token")
	}
	return data.Token, err
}

// Providers returns the ways to connect to each camera that Wyze lists, by MAC: tutk
// is the local one, others are webrtc and lake.
func (c *Cloud) Providers() (map[string][]string, error) {
	var data any
	err := c.webCall(baseURLCore+"/app/v4/home/get-home-devices", webInfoStreams, map[string]any{
		"device_category": "camera", "env": "", "nonce": time.Now().UnixMilli(),
	}, &data)
	if err != nil {
		return nil, err
	}
	providers := map[string][]string{}
	findProviders(data, providers)
	return providers, nil
}

// findProviders looks for the cameras anywhere in the answer, because only the part
// around the providers is known.
func findProviders(v any, found map[string][]string) {
	switch v := v.(type) {
	case []any:
		for _, item := range v {
			findProviders(item, found)
		}
	case map[string]any:
		param, _ := v["device_param"].(map[string]any)
		if param == nil {
			param, _ = v["device_params"].(map[string]any)
		}
		p2p, _ := param["p2p"].(map[string]any)
		names, _ := p2p["providers"].([]any)
		for _, key := range []string{"mac", "device_mac", "device_id"} {
			mac, _ := v[key].(string)
			if mac == "" || names == nil {
				continue
			}
			var list []string
			for _, name := range names {
				if s, ok := name.(string); ok {
					list = append(list, s)
				}
			}
			found[strings.ToUpper(mac)] = list
			break
		}
		for _, item := range v {
			findProviders(item, found)
		}
	}
}

// webCall sends a request as Wyze's web app does.
func (c *Cloud) webCall(url, info string, payload, result any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequest("POST", url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	token := c.tokens.Access
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", token)
	// Wyze's own names have underscores or no capitals
	req.Header["access_token"] = []string{token}
	req.Header["appid"] = []string{webAppID}
	req.Header["appinfo"] = []string{info}
	req.Header["requestid"] = []string{fmt.Sprint(100_000_000 + rand.IntN(900_000_000))}
	req.Header["signature2"] = []string{webSignature(body, token)}

	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		return fmt.Errorf("%w: HTTP 401", ErrTokenRejected)
	}
	answer, err := readBody(resp)
	if err != nil {
		return err
	}
	var r struct {
		Code json.RawMessage `json:"code"` // a string or a number
		Msg  string          `json:"msg"`
		Data json.RawMessage `json:"data"`
	}
	if err = json.Unmarshal(answer, &r); err != nil {
		return fmt.Errorf("wyze: failed to parse answer (HTTP %d): %w", resp.StatusCode, err)
	}
	if err = codeError(strings.Trim(string(r.Code), `"`), r.Msg); err != nil {
		return err
	}
	if err = json.Unmarshal(r.Data, result); err != nil {
		return fmt.Errorf("wyze: failed to parse answer: %w", err)
	}
	return nil
}

func webSignature(body []byte, token string) string {
	key := md5.Sum([]byte(token + webSecret))
	mac := hmac.New(md5.New, []byte(hex.EncodeToString(key[:])))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// userID reads the account's ID from the access token, which is a JWT.
func (c *Cloud) userID() (string, error) {
	parts := strings.Split(c.tokens.Access, ".")
	if len(parts) == 3 {
		var claims struct {
			UserID string `json:"user_id"`
		}
		b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
		if err == nil && json.Unmarshal(b, &claims) == nil && claims.UserID != "" {
			return claims.UserID, nil
		}
	}
	return "", errors.New("wyze: lake: the access token doesn't tell the user")
}

// unwrap decrypts what Wyze encrypted with the access token.
func unwrap(text, token string) (string, error) {
	data, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		return "", fmt.Errorf("wyze: lake: damaged key: %w", err)
	}
	plain, ok := decryptXXTEA(data, []byte(token))
	if !ok {
		return "", errors.New("wyze: lake: the key can't be decrypted")
	}
	return string(plain), nil
}

// decryptXXTEA is for data with its length at the end, as the xxtea library for
// JavaScript makes it. The key is the first 16 bytes.
func decryptXXTEA(data, key []byte) ([]byte, bool) {
	const delta = 0x9E3779B9
	n := len(data) / 4
	if len(data)%4 != 0 || n < 2 {
		return nil, false
	}
	var k [4]uint32
	padded := make([]byte, 16)
	copy(padded, key)
	for i := range k {
		k[i] = binary.LittleEndian.Uint32(padded[4*i:])
	}
	v := make([]uint32, n)
	for i := range v {
		v[i] = binary.LittleEndian.Uint32(data[4*i:])
	}
	y := v[0]
	for sum := uint32(6+52/n) * delta; sum != 0; sum -= delta {
		e := sum >> 2 & 3
		for p := n - 1; p >= 0; p-- {
			z := v[(p+n-1)%n]
			v[p] -= (((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4))) ^ ((sum ^ y) + (k[(uint32(p)&3)^e] ^ z))
			y = v[p]
		}
	}
	size := int(v[n-1])
	if size > 4*(n-1) || size < 4*(n-1)-3 {
		return nil, false
	}
	plain := make([]byte, 0, 4*n)
	for _, word := range v {
		plain = binary.LittleEndian.AppendUint32(plain, word)
	}
	return plain[:size], true
}
