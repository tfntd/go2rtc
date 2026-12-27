package wyze

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AlexxIT/go2rtc/pkg/agora"
	"github.com/AlexxIT/go2rtc/pkg/core"
	"github.com/AlexxIT/go2rtc/pkg/h265"
	"github.com/AlexxIT/go2rtc/pkg/tutk"
	"github.com/gorilla/websocket"
	"github.com/pion/ice/v4"
	"github.com/pion/interceptor"
	"github.com/pion/interceptor/pkg/nack"
	"github.com/pion/rtcp"
	"github.com/pion/rtp"
	"github.com/pion/sdp/v3"
	"github.com/pion/webrtc/v4"
	"github.com/stretchr/testify/require"
)

const (
	lakeMAC   = "AABBCCDDEE04"
	lakeModel = "HL_PAN4"
	smallSPS  = "QgEBIUAAAAMAkAAAAwAAAwCWoAUCAWlnpbkShc1AQIC4QAAAAwBAAAAFFEn/eEAOpgAV+V8IBBA=" // 640x360
	largeSPS  = "QgEBAWAAAAMAAAMAAAMAAAMAmaAAoAgBaH+KrTuiS7/8AAQABbAgApMuADN/mAE="             // 5120x1440
)

// lakeToken is an access token that tells the user.
func lakeToken(n int) string {
	claims := fmt.Sprintf(`{"user_id":"user-1","n":%d}`, n)
	return "eyJhbGciOiJIUzI1NiJ9." + base64.RawURLEncoding.EncodeToString([]byte(claims)) + ".sig"
}

func encryptXXTEA(plain, key []byte) string {
	n := (len(plain)+3)/4 + 1
	padded := make([]byte, 4*n)
	copy(padded, plain)
	binary.LittleEndian.PutUint32(padded[4*(n-1):], uint32(len(plain)))
	v := make([]uint32, n)
	for i := range v {
		v[i] = binary.LittleEndian.Uint32(padded[4*i:])
	}
	var k [4]uint32
	for i := range k {
		k[i] = binary.LittleEndian.Uint32(key[4*i:])
	}
	sum, z := uint32(0), v[n-1]
	for range 6 + 52/n {
		sum += 0x9E3779B9
		e := sum >> 2 & 3
		for p := range n {
			y := v[(p+1)%n]
			v[p] += (((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4))) ^ ((sum ^ y) + (k[(uint32(p)&3)^e] ^ z))
			z = v[p]
		}
	}
	for i, word := range v {
		binary.LittleEndian.PutUint32(padded[4*i:], word)
	}
	return base64.StdEncoding.EncodeToString(padded)
}

func TestXXTEA(t *testing.T) {
	// From the library's own documentation.
	plain, ok := decryptXXTEA(must(base64.StdEncoding.DecodeString("QncB1C0rHQoZ1eRiPM4dsZtRi9pNrp7sqvX76cFXvrrIHXL6")), []byte("1234567890"))
	require.True(t, ok)
	require.Equal(t, "Hello World! 你好，中国！", string(plain))

	for _, text := range []string{"a", "0123456789abcdef", strings.Repeat("key", 30)} {
		got, err := unwrap(encryptXXTEA([]byte(text), []byte(lakeToken(1))), lakeToken(1))
		require.NoError(t, err)
		require.Equal(t, text, got)
	}
	_, err := unwrap(encryptXXTEA([]byte("text"), []byte("another key 1234")), lakeToken(1))
	require.Error(t, err)
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// lakeWorld is Wyze's servers, Agora's servers and a camera.
type lakeWorld struct {
	t      *testing.T
	server *httptest.Server
	token  string // that Wyze accepts

	drop    atomic.Int32 // one of so many video packets, the first time
	forget  atomic.Bool  // don't send lost packets again
	silent  atomic.Bool  // the camera never comes
	expires atomic.Bool  // tell that the token expires
	renewed atomic.Int32
	plis    atomic.Int32
	left    atomic.Bool

	mu       sync.Mutex
	sizes    []string
	requests []string
	kick     func(kind string, message any) // to the viewer
}

func newLakeWorld(t *testing.T) *lakeWorld {
	w := &lakeWorld{t: t, token: lakeToken(1)}
	mux := http.NewServeMux()
	mux.HandleFunc("/app/", w.wyze)
	mux.HandleFunc("/lookup", func(rw http.ResponseWriter, r *http.Request) {
		var request struct {
			AppID string `json:"appid"`
		}
		if json.Unmarshal([]byte(r.FormValue("request")), &request) != nil || request.AppID != "app" {
			t.Error("bad lookup")
		}
		_, _ = io.WriteString(rw, `{"enter_ts":1,"opid":2,"response_body":[{"buffer":{"code":0,"flag":4096,"uid":1,"cid":2,"cname":"channel","cert":"ticket","edges_services":[{"ip":"192.0.2.1","port":4700}]}}]}`)
	})
	mux.HandleFunc("/gateway", w.gateway)
	w.server = httptest.NewServer(mux)

	oldWeb, oldCore := baseURLWeb, baseURLCore
	baseURLWeb, baseURLCore = w.server.URL, w.server.URL
	lakeSettings = loopback
	lakeConfig = func(cfg *agora.Config) {
		cfg.LookupURLs = []string{w.server.URL + "/broken", w.server.URL + "/lookup"}
		cfg.GatewayURL = func(string) string { return "ws" + strings.TrimPrefix(w.server.URL, "http") + "/gateway" }
	}
	t.Cleanup(func() {
		baseURLWeb, baseURLCore, lakeSettings, lakeConfig = oldWeb, oldCore, nil, nil
		w.server.CloseClientConnections()
		w.server.Close()
	})
	return w
}

func loopback(s *webrtc.SettingEngine) {
	s.SetIncludeLoopbackCandidate(true)
	s.SetInterfaceFilter(func(name string) bool { return strings.HasPrefix(name, "lo") })
	s.SetICEMulticastDNSMode(ice.MulticastDNSModeDisabled)
}

func (w *lakeWorld) wyze(rw http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	token := r.Header["Access_token"] // as Go reads it
	if len(token) != 1 || token[0] != w.token || r.Header.Get("Signature2") != webSignature(body, w.token) {
		_, _ = io.WriteString(rw, `{"code":"2001","msg":"access token error"}`)
		return
	}
	w.mu.Lock()
	w.requests = append(w.requests, r.URL.Path)
	w.mu.Unlock()
	switch r.URL.Path {
	case "/app/v4/camera/get-streams":
		_, _ = fmt.Fprintf(rw, `{"code":1,"data":[{"params":{"channel":"channel","protocol":3,"encryption_mode":7,"encryption_key":%q,"encryption_salt":%q}}]}`,
			encryptXXTEA([]byte("the key"), []byte(token[0])), encryptXXTEA([]byte("c2FsdA=="), []byte(token[0])))
	case "/app/v4/wcsa/create-connection":
		var request struct{ UID int }
		_ = json.Unmarshal(body, &request)
		_, _ = fmt.Fprintf(rw, `{"code":"1","data":{"app_id":"app","uid":%d,"device_uid":1,"rtc_token":"rtc-1","p2p_mode":true}}`, request.UID)
	case "/app/v4/wcsa/renew-token":
		_, _ = io.WriteString(rw, `{"code":"1","data":{"rtc_token":"rtc-2"}}`)
	case "/app/v4/home/get-home-devices":
		_, _ = io.WriteString(rw, `{"code":"1","data":{"home":[{"devices":[
			{"device_id":"aabbccddee04","device_model":"HL_PAN4","device_param":{"p2p":{"providers":["lake"]}}},
			{"device_id":"AABBCCDDEE02","device_param":{"p2p":{"providers":["tutk","webrtc"]}}},
			{"device_id":"AABBCCDDEE05","device_param":{}}]}]}}`)
	default:
		http.NotFound(rw, r)
	}
}

func (w *lakeWorld) ask(call func(*Cloud) error) error {
	return call(NewCloudFromTokens(Tokens{Access: w.token}))
}

func (w *lakeWorld) asked(size string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.sizes) > 0 && w.sizes[len(w.sizes)-1] == size
}

// dropper loses packets on their way. The ones that are sent again come through.
type dropper struct {
	interceptor.NoOp
	w *lakeWorld
}

func (d *dropper) NewInterceptor(string) (interceptor.Interceptor, error) { return d, nil }

func (d *dropper) BindLocalStream(info *interceptor.StreamInfo, writer interceptor.RTPWriter) interceptor.RTPWriter {
	seen := map[uint16]bool{}
	var mu sync.Mutex
	return interceptor.RTPWriterFunc(func(h *rtp.Header, payload []byte, a interceptor.Attributes) (int, error) {
		if h.PayloadType == 101 && d.w.forget.Load() {
			return len(payload), nil // sent again
		}
		if h.PayloadType != 100 {
			return writer.Write(h, payload, a)
		}
		mu.Lock()
		again := seen[h.SequenceNumber]
		seen[h.SequenceNumber] = true
		mu.Unlock()
		if n := d.w.drop.Load(); n > 0 && int32(h.SequenceNumber)%n == 0 && (!again || d.w.forget.Load()) {
			return len(payload), nil
		}
		return writer.Write(h, payload, a)
	})
}

// gateway is Agora's, and the camera behind it. The media is real WebRTC.
func (w *lakeWorld) gateway(rw http.ResponseWriter, r *http.Request) {
	ws, err := (&websocket.Upgrader{}).Upgrade(rw, r, nil)
	if err != nil {
		w.t.Error(err)
		return
	}
	defer ws.Close()
	var writing sync.Mutex
	send := func(v any) {
		writing.Lock()
		defer writing.Unlock()
		_ = ws.WriteJSON(v)
	}
	event := func(kind string, message any) { send(map[string]any{"_type": kind, "_message": message}) }
	w.mu.Lock()
	w.kick = event
	w.mu.Unlock()

	var pc *webrtc.PeerConnection
	var video, sound *webrtc.TrackLocalStaticRTP
	var videoSSRC, rtxSSRC, soundSSRC webrtc.SSRC
	size, stop := &atomic.Value{}, make(chan struct{})
	size.Store("360p")
	defer close(stop)
	published := false
	subscribed := map[string]bool{}

	for {
		var m struct {
			ID      string          `json:"_id"`
			Type    string          `json:"_type"`
			Message json.RawMessage `json:"_message"`
		}
		if err := ws.ReadJSON(&m); err != nil {
			return
		}
		switch m.Type {
		case "join_v3":
			var join struct {
				Key    string `json:"channel_key"`
				Mode   string `json:"aes_mode"`
				Secret string `json:"aes_secret"`
				Salt   string `json:"aes_salt"`
				Codec  string
				ORTC   json.RawMessage
				AP     map[string]any `json:"ap_response"`
			}
			_ = json.Unmarshal(m.Message, &join)
			if join.Key != "rtc-1" || join.Mode != "aes-128-gcm2" || len(join.Secret) != 172 || join.Salt != "c2FsdA==" || join.Codec != "h265" || join.AP["ticket"] != "ticket" {
				w.t.Errorf("bad join: %s", m.Message)
			}
			api := w.gatewayAPI()
			pc = must(api.NewPeerConnection(webrtc.Configuration{}))
			defer pc.Close()
			sound = must(webrtc.NewTrackLocalStaticRTP(webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypePCMU}, "a", "cam"))
			video = must(webrtc.NewTrackLocalStaticRTP(webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeH265}, "v", "cam"))
			if err := pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeOffer, SDP: offerFrom(w.t, join.ORTC)}); err != nil {
				w.t.Error(err)
				return
			}
			senders := []*webrtc.RTPSender{must(pc.AddTrack(sound)), must(pc.AddTrack(video))}
			answer := must(pc.CreateAnswer(nil))
			gathered := webrtc.GatheringCompletePromise(pc)
			if err := pc.SetLocalDescription(answer); err != nil {
				w.t.Error(err)
				return
			}
			<-gathered
			soundSSRC = senders[0].GetParameters().Encodings[0].SSRC
			videoSSRC = senders[1].GetParameters().Encodings[0].SSRC
			rtxSSRC = senders[1].GetParameters().Encodings[0].RTX.SSRC
			for _, sender := range senders {
				go func() {
					for {
						packets, _, err := sender.ReadRTCP()
						if err != nil {
							return
						}
						for _, p := range packets {
							if _, ok := p.(*rtcp.PictureLossIndication); ok {
								w.plis.Add(1)
							}
						}
					}
				}()
			}
			event("on_user_online", map[string]any{"uid": 1}) // comes before the answer
			send(map[string]any{"_id": m.ID, "_type": "", "_result": "success", "_message": map[string]any{
				"ortc": ortcFrom(w.t, pc.LocalDescription().SDP, join.ORTC),
			}})
			if w.expires.Load() {
				event("on_token_privilege_will_expire", nil)
			}
		case "ping":
			send(map[string]any{"_id": m.ID, "_result": "success"})
		case "renew_token":
			if !strings.Contains(string(m.Message), "rtc-2") {
				w.t.Errorf("bad token: %s", m.Message)
			}
			w.renewed.Add(1)
		case "data_stream":
			var data struct{ Payload []byte }
			_ = json.Unmarshal(m.Message, &data)
			var commands []struct {
				Cmd, Action string
				Params      struct{ UserID string }
				Props       map[string]string
			}
			if err := json.Unmarshal(data.Payload, &commands); err != nil {
				w.t.Errorf("bad command: %s", data.Payload)
			}
			for _, c := range commands {
				if s := c.Props["camera::resolution"]; c.Cmd == "set_property" && s != "" {
					w.mu.Lock()
					w.sizes = append(w.sizes, s)
					w.mu.Unlock()
					size.Store(s)
				}
				if c.Cmd == "run_action" && c.Action == "sight-safe::check-user" && c.Params.UserID == "user-1" && !published && !w.silent.Load() {
					published = true
					event("on_add_audio_stream", map[string]any{"uid": 1, "ssrcId": soundSSRC, "cname": "cam", "audio": true})
					event("on_add_video_stream", map[string]any{"uid": 77, "ssrcId": 12345, "video": true}) // another viewer
					event("on_add_video_stream", map[string]any{"uid": 1, "ssrcId": videoSSRC, "rtxSsrcId": rtxSSRC, "cname": "cam", "video": true})
				}
			}
		case "subscribe":
			var s struct {
				UID  int    `json:"stream_id"`
				Kind string `json:"stream_type"`
			}
			_ = json.Unmarshal(m.Message, &s)
			if s.UID != 1 || subscribed[s.Kind] {
				w.t.Errorf("bad subscription: %s", m.Message)
				continue
			}
			subscribed[s.Kind] = true
			if s.Kind == "video" {
				go w.film(video, size, stop)
			} else {
				go speak(sound, stop)
			}
		case "leave":
			w.left.Store(true)
		}
	}
}

func (w *lakeWorld) gatewayAPI() *webrtc.API {
	m := &webrtc.MediaEngine{}
	feedback := []webrtc.RTCPFeedback{{Type: "nack"}, {Type: "nack", Parameter: "pli"}}
	_ = m.RegisterCodec(webrtc.RTPCodecParameters{RTPCodecCapability: webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeH265, ClockRate: 90000, RTCPFeedback: feedback}, PayloadType: 100}, webrtc.RTPCodecTypeVideo)
	_ = m.RegisterCodec(webrtc.RTPCodecParameters{RTPCodecCapability: webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeRTX, ClockRate: 90000, SDPFmtpLine: "apt=100"}, PayloadType: 101}, webrtc.RTPCodecTypeVideo)
	_ = m.RegisterCodec(webrtc.RTPCodecParameters{RTPCodecCapability: webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypePCMU, ClockRate: 8000}}, webrtc.RTPCodecTypeAudio)
	i := &interceptor.Registry{}
	i.Add(&dropper{w: w}) // nearest to the wire
	i.Add(must(nack.NewResponderInterceptor()))
	s := webrtc.SettingEngine{}
	loopback(&s)
	s.SetLite(true)
	_ = s.SetAnsweringDTLSRole(webrtc.DTLSRoleClient)
	return webrtc.NewAPI(webrtc.WithMediaEngine(m), webrtc.WithInterceptorRegistry(i), webrtc.WithSettingEngine(s))
}

// film sends a full picture every second at 25 pictures a second.
func (w *lakeWorld) film(track *webrtc.TrackLocalStaticRTP, size *atomic.Value, stop chan struct{}) {
	pay := &h265.Payloader{}
	tick := time.NewTicker(40 * time.Millisecond)
	defer tick.Stop()
	seq := uint16(65500) // it starts over soon
	for i := 0; ; i++ {
		select {
		case <-tick.C:
		case <-stop:
			return
		}
		var avcc []byte
		add := func(nalu []byte) {
			avcc = binary.BigEndian.AppendUint32(avcc, uint32(len(nalu)))
			avcc = append(avcc, nalu...)
		}
		slice := make([]byte, 6000)
		slice[0], slice[1], slice[2] = 1<<1, 1, 0x80
		if i%25 == 0 {
			sps := smallSPS
			if size.Load() == "2k" {
				sps = largeSPS
			}
			add([]byte{h265.NALUTypeVPS << 1, 1, 0xC, 1})
			add(must(base64.StdEncoding.DecodeString(sps)))
			add([]byte{h265.NALUTypePPS << 1, 1, 0xC0, 1})
			slice[0] = h265.NALUTypeIFrame << 1
		}
		binary.BigEndian.PutUint32(slice[3:], uint32(i))
		add(slice)
		payloads := pay.Payload(1100, avcc)
		for n, payload := range payloads {
			_ = track.WriteRTP(&rtp.Packet{
				Header: rtp.Header{Version: 2, SequenceNumber: seq, Timestamp: uint32(i) * 3600, Marker: n == len(payloads)-1}, Payload: payload,
			})
			seq++
		}
	}
}

func speak(track *webrtc.TrackLocalStaticRTP, stop chan struct{}) {
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for i := uint16(0); ; i++ {
		select {
		case <-tick.C:
			_ = track.WriteRTP(&rtp.Packet{Header: rtp.Header{Version: 2, SequenceNumber: i, Timestamp: uint32(i) * 160}, Payload: make([]byte, 160)})
		case <-stop:
			return
		}
	}
}

type testORTC struct {
	ICE struct {
		Ufrag string `json:"iceUfrag"`
		Pwd   string `json:"icePwd"`
	} `json:"iceParameters"`
	DTLS struct {
		Fingerprints []struct {
			Hash  string `json:"hashFunction"`
			Value string `json:"fingerprint"`
		} `json:"fingerprints"`
	} `json:"dtlsParameters"`
	RTP struct {
		Recv json.RawMessage `json:"recv"`
	} `json:"rtpCapabilities"`
}

// offerFrom makes an SDP again of what the gateway got.
func offerFrom(t *testing.T, raw []byte) string {
	var o testORTC
	require.NoError(t, json.Unmarshal(raw, &o))
	common := fmt.Sprintf("c=IN IP4 0.0.0.0\r\na=ice-ufrag:%s\r\na=ice-pwd:%s\r\na=fingerprint:%s %s\r\na=setup:actpass\r\na=rtcp-mux\r\na=recvonly\r\n",
		o.ICE.Ufrag, o.ICE.Pwd, o.DTLS.Fingerprints[0].Hash, o.DTLS.Fingerprints[0].Value)
	return "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0 1\r\n" +
		"m=audio 9 UDP/TLS/RTP/SAVPF 0\r\n" + common + "a=mid:0\r\na=rtpmap:0 PCMU/8000\r\n" +
		"m=video 9 UDP/TLS/RTP/SAVPF 100 101\r\n" + common + "a=mid:1\r\na=rtpmap:100 H265/90000\r\na=rtcp-fb:100 nack\r\na=rtcp-fb:100 nack pli\r\na=rtpmap:101 rtx/90000\r\na=fmtp:101 apt=100\r\n"
}

// ortcFrom is how the gateway answers.
func ortcFrom(t *testing.T, answer string, offer []byte) map[string]any {
	sd := &sdp.SessionDescription{}
	require.NoError(t, sd.UnmarshalString(answer))
	md := sd.MediaDescriptions[0]
	get := func(key string) string {
		if v, ok := md.Attribute(key); ok {
			return v
		}
		v, _ := sd.Attribute(key)
		return v
	}
	var candidates []any
	for _, a := range md.Attributes {
		if a.Key == "candidate" {
			f := strings.Fields(a.Value)
			priority, _ := strconv.Atoi(f[3])
			port, _ := strconv.Atoi(f[5])
			candidates = append(candidates, map[string]any{"foundation": f[0], "ip": f[4], "port": port, "priority": priority, "protocol": f[2], "type": "host"})
		}
	}
	hash, value, _ := strings.Cut(get("fingerprint"), " ")
	var o testORTC
	require.NoError(t, json.Unmarshal(offer, &o))
	return map[string]any{
		"iceParameters":   map[string]any{"iceUfrag": get("ice-ufrag"), "icePwd": get("ice-pwd"), "candidates": candidates},
		"dtlsParameters":  map[string]any{"role": "server", "fingerprints": []any{map[string]any{"hashFunction": hash, "fingerprint": value}}},
		"rtpCapabilities": map[string]any{"sendrecv": o.RTP.Recv},
	}
}

type lakeViewer struct {
	pictures, full, sounds, broken atomic.Int32
	height                         atomic.Int32
	ended                          chan error
}

func (w *lakeWorld) watch(query url.Values) (*LakeProducer, *lakeViewer) {
	w.t.Helper()
	p, err := NewLakeProducer(w.ask, lakeMAC, lakeModel, query)
	require.NoError(w.t, err)
	w.t.Cleanup(func() { _ = p.Stop() })
	v := &lakeViewer{ended: make(chan error, 1)}
	last := int64(-1)
	for _, media := range p.GetMedias() {
		track, err := p.GetTrack(media, media.Codecs[0])
		require.NoError(w.t, err)
		track.AppendChild(&core.Node{Codec: media.Codecs[0], Input: func(packet *core.Packet) {
			if media.Kind == core.KindAudio {
				v.sounds.Add(1)
				return
			}
			v.pictures.Add(1)
			b := packet.Payload
			if h265.IsKeyframe(b) {
				v.full.Add(1)
				v.height.Store(int32(pictureHeight(b)))
			}
			if len(b) < 6004 || binary.BigEndian.Uint32(b[len(b)-6004:]) != 6000 {
				v.broken.Add(1)
				return
			}
			n := int64(binary.BigEndian.Uint32(b[len(b)-6000+3:]))
			if n <= last || packet.Timestamp != uint32(n)*3600 {
				v.broken.Add(1)
			}
			last = n
		}})
	}
	go func() { v.ended <- p.Start() }()
	return p, v
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	require.Eventually(t, ok, 8*time.Second, 20*time.Millisecond, what)
}

func TestLakeVideo(t *testing.T) {
	w := newLakeWorld(t)
	w.expires.Store(true)
	p, v := w.watch(url.Values{"size": {"2k"}})
	eventually(t, "video and sound", func() bool { return v.pictures.Load() > 30 && v.sounds.Load() > 10 })
	eventually(t, "the size", func() bool { return v.height.Load() == 1440 })
	require.Equal(t, "2k", p.Size())
	require.EqualValues(t, 1, w.renewed.Load())
	require.Zero(t, v.broken.Load())
	stats := p.Stats()
	require.Zero(t, stats.Missing)
	require.Greater(t, stats.Packets, 100)

	p.SetQuality(url.Values{"size": {"360p"}})
	eventually(t, "the small size", func() bool { return w.asked("360p") && v.height.Load() == 360 })

	require.NoError(t, p.Stop())
	eventually(t, "leaving", w.left.Load)
	require.Error(t, <-v.ended)
}

func TestLakeRepairsLostPackets(t *testing.T) {
	w := newLakeWorld(t)
	w.drop.Store(17)
	p, v := w.watch(nil)
	eventually(t, "video", func() bool { return v.pictures.Load() > 60 })
	stats := p.Stats()
	require.Greater(t, stats.Resent+stats.Late, 5)
	require.Zero(t, stats.Missing, "%+v", stats)
	require.Zero(t, v.broken.Load())
}

func TestLakeGivesUpLostPackets(t *testing.T) {
	w := newLakeWorld(t)
	p, v := w.watch(nil)
	eventually(t, "video", func() bool { return v.pictures.Load() > 10 })
	before := w.plis.Load()
	w.forget.Store(true)
	w.drop.Store(40)
	eventually(t, "a loss", func() bool { return p.Stats().Missing > 0 && w.plis.Load() > before })
	w.drop.Store(0)
	n := v.pictures.Load()
	eventually(t, "more video", func() bool { return v.pictures.Load() > n+30 })
	require.Zero(t, v.broken.Load(), "damaged pictures must not be shown")
	require.Positive(t, p.Stats().Broken)
}

func TestLakeEnds(t *testing.T) {
	w := newLakeWorld(t)
	_, v := w.watch(nil)
	w.kick("on_user_offline", map[string]any{"uid": 77}) // another viewer
	n := v.pictures.Load()
	eventually(t, "video", func() bool { return v.pictures.Load() > n+10 })
	w.kick("on_user_offline", map[string]any{"uid": 1})
	select {
	case err := <-v.ended:
		require.ErrorContains(t, err, "the camera left")
	case <-time.After(3 * time.Second):
		t.Fatal("it goes on")
	}
}

func TestLakeCameraStaysAway(t *testing.T) {
	old := lakeVideoTimeout
	lakeVideoTimeout = time.Second
	defer func() { lakeVideoTimeout = old }()
	w := newLakeWorld(t)
	w.silent.Store(true)
	_, err := NewLakeProducer(w.ask, lakeMAC, lakeModel, nil)
	require.ErrorContains(t, err, "probe: no video in 1s")
	eventually(t, "leaving", w.left.Load)
}

func TestLakeOldToken(t *testing.T) {
	w := newLakeWorld(t)
	_, err := NewCloudFromTokens(Tokens{Access: lakeToken(2)}).LakeSession(lakeMAC, lakeModel)
	require.ErrorIs(t, err, ErrTokenRejected)
	_, err = NewCloudFromTokens(Tokens{Access: "no JWT"}).LakeSession(lakeMAC, lakeModel)
	require.Error(t, err)
	_, err = NewLakeProducer(func(func(*Cloud) error) error { return errors.New("signed out") }, lakeMAC, lakeModel, nil)
	require.EqualError(t, err, "signed out")
	_ = w
}

func TestProviders(t *testing.T) {
	w := newLakeWorld(t)
	list, err := NewCloudFromTokens(Tokens{Access: w.token}).Providers()
	require.NoError(t, err)
	require.Equal(t, map[string][]string{"AABBCCDDEE04": {"lake"}, "AABBCCDDEE02": {"tutk", "webrtc"}}, list)
}

func TestLakeSizer(t *testing.T) {
	var s lakeSizer
	s.set("")
	require.Equal(t, "HD", s.name())
	now, stats := time.Now(), tutk.Stats{}
	run := func(missing int, windows int) {
		for range windows {
			now = now.Add(sizeWindow)
			stats.Packets += 1000
			stats.Missing += missing
			s.check(now, stats)
		}
	}
	s.check(now, stats)
	run(100, 1)
	require.Equal(t, "SD", s.name())
	run(100, 5)
	require.Equal(t, "360p", s.name())
	run(0, 5)
	require.Equal(t, "360p", s.name())
	run(0, 1)
	require.Equal(t, "SD", s.name())
	run(0, 6)
	require.Equal(t, "HD", s.name())
	run(0, 50)
	require.Equal(t, "HD", s.name(), "4K must be asked for")
	require.True(t, s.fits(1080))
	require.False(t, s.fits(360))
	require.False(t, s.fits(2160))

	s.set("2k")
	run(500, 5)
	require.Equal(t, "2k", s.name())
	require.True(t, s.fits(2160))
}

func TestOrderer(t *testing.T) {
	var o orderer
	now := time.Now()
	add := func(seq uint16) (list []uint16, gap bool) {
		ready, gap := o.add(now, &rtp.Packet{Header: rtp.Header{SequenceNumber: seq}})
		for _, p := range ready {
			list = append(list, p.SequenceNumber)
		}
		return list, gap
	}
	list, _ := add(65534)
	require.Equal(t, []uint16{65534}, list)
	list, _ = add(0)
	require.Empty(t, list)
	now = now.Add(100 * time.Millisecond)
	list, gap := add(65535) // sent again
	require.Equal(t, []uint16{65535, 0}, list)
	require.False(t, gap)
	require.Equal(t, 1, o.resent)
	list, _ = add(0)
	require.Empty(t, list)
	require.Equal(t, 1, o.twice)

	add(3)
	now = now.Add(orderWait)
	list, gap = add(4)
	require.Equal(t, []uint16{3, 4}, list)
	require.True(t, gap)
	require.Equal(t, 2, o.missing)

	list, gap = add(40000) // starts over
	require.Equal(t, []uint16{40000}, list)
	require.True(t, gap)
}
