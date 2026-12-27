package wyze

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AlexxIT/go2rtc/pkg/agora"
	"github.com/AlexxIT/go2rtc/pkg/core"
	"github.com/AlexxIT/go2rtc/pkg/h264/annexb"
	"github.com/AlexxIT/go2rtc/pkg/h265"
	"github.com/AlexxIT/go2rtc/pkg/tutk"
	"github.com/pion/ice/v4"
	"github.com/pion/interceptor"
	"github.com/pion/interceptor/pkg/nack"
	"github.com/pion/rtcp"
	"github.com/pion/rtp"
	"github.com/pion/webrtc/v4"
)

const (
	lakeJoinTimeout = 25 * time.Second // to reach Wyze's and Agora's servers

	lakeStall       = 10 * time.Second // without a picture, the connection is dead
	lakeWakeFast    = 3 * time.Second  // how often the camera is told that somebody watches
	lakeWakeSlow    = 10 * time.Second // the same once it sends video
	lakeAskSize     = 4 * time.Second  // how often it's asked again for a size it doesn't send
	lakeAskSizeMost = 10               // after that many times only every lakeAskSizeSlow
	lakeAskSizeSlow = 30 * time.Second
	lakeRenew       = 40 * time.Minute // tokens last an hour
	lakeSoundUID    = 3                // some cameras send the sound as this member
)

// lakeVideoTimeout is how long the camera has to join and send a full picture.
var lakeVideoTimeout = 30 * time.Second

// Tests change these.
var (
	lakeSettings func(*webrtc.SettingEngine)
	lakeConfig   func(*agora.Config)
)

func newLakeAPI() (*webrtc.API, error) {
	m := &webrtc.MediaEngine{}
	feedback := []webrtc.RTCPFeedback{{Type: "nack"}, {Type: "nack", Parameter: "pli"}, {Type: "ccm", Parameter: "fir"}}
	// Only H265: the gateway takes the first codec for what the camera sends.
	for _, codec := range []webrtc.RTPCodecParameters{
		{RTPCodecCapability: webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeH265, ClockRate: 90000, RTCPFeedback: feedback}, PayloadType: 100},
		{RTPCodecCapability: webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeRTX, ClockRate: 90000, SDPFmtpLine: "apt=100"}, PayloadType: 101},
	} {
		if err := m.RegisterCodec(codec, webrtc.RTPCodecTypeVideo); err != nil {
			return nil, err
		}
	}
	err := m.RegisterCodec(webrtc.RTPCodecParameters{
		RTPCodecCapability: webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypePCMU, ClockRate: 8000},
	}, webrtc.RTPCodecTypeAudio)
	if err != nil {
		return nil, err
	}

	i := &interceptor.Registry{}
	ask, err := nack.NewGeneratorInterceptor(nack.GeneratorSize(4096), nack.GeneratorInterval(50*time.Millisecond))
	if err != nil {
		return nil, err
	}
	i.Add(ask)
	if err = webrtc.ConfigureRTCPReports(i); err != nil {
		return nil, err
	}
	if err = webrtc.ConfigureTWCCSender(m, i); err != nil {
		return nil, err
	}

	s := webrtc.SettingEngine{}
	s.SetICEMulticastDNSMode(ice.MulticastDNSModeDisabled)
	s.SetNetworkTypes([]webrtc.NetworkType{webrtc.NetworkTypeUDP4})
	s.SetReceiveMTU(1600)
	// Packets that are sent again come much later than the next ones.
	s.SetSRTPReplayProtectionWindow(orderMost)
	if lakeSettings != nil {
		lakeSettings(&s)
	}
	return webrtc.NewAPI(webrtc.WithMediaEngine(m), webrtc.WithInterceptorRegistry(i), webrtc.WithSettingEngine(s)), nil
}

// LakeProducer is the video of a camera that sends it through Agora's servers.
type LakeProducer struct {
	core.Connection
	conn *lakeConn
	held *core.Packet // read by the probe

	video, sound *core.Codec
}

// lakeConn is everything that has to be closed.
type lakeConn struct {
	ask        func(func(*Cloud) error) error
	mac, model string
	session    *LakeSession
	pc         *webrtc.PeerConnection
	client     *agora.Client

	pictures chan *core.Packet
	sounds   chan *core.Packet

	done chan struct{}
	once sync.Once
	err  error // set before done is closed

	mu      sync.Mutex
	streams []agora.Stream // one for each kind
	order   orderer
	frames  int
	broken  int
	size    lakeSizer
	height  int // of the picture now, 0 until there is one
	asked   int // times for the size, since it was wrong
	askedAt time.Time
	lost    bool // a full picture is needed
	pliAt   time.Time
	ssrc    uint32

	playing atomic.Bool
}

// NewLakeProducer connects to a camera with ProviderLake, and waits for its video. ask
// has to call its argument with a Cloud that is signed in, renew the tokens and call it
// again if it returns ErrTokenRejected. It's called again while the video runs.
//
// The query can have size: 360p, SD, HD or 2k. The camera then stays at that. Without
// one, it follows what the link can carry, up to HD.
func NewLakeProducer(ask func(func(*Cloud) error) error, mac, model string, query url.Values) (*LakeProducer, error) {
	c := &lakeConn{
		ask: ask, mac: mac, model: model,
		pictures: make(chan *core.Packet, 32), sounds: make(chan *core.Packet, 32),
		done: make(chan struct{}), lost: true,
	}
	c.size.set(query.Get("size"))
	if err := c.connect(); err != nil {
		c.fail(err)
		return nil, err
	}

	var first *core.Packet
	timeout := time.NewTimer(lakeVideoTimeout)
	defer timeout.Stop()
	for first == nil {
		select {
		case first = <-c.pictures:
			if !h265.IsKeyframe(first.Payload) || h265.NALUType(first.Payload) != h265.NALUTypeVPS {
				first = nil
			}
		case <-c.sounds: // too early
		case <-c.done:
			return nil, c.err
		case <-timeout.C:
			stats := c.stats()
			err := fmt.Errorf("wyze: probe: no video in %s", lakeVideoTimeout)
			if stats.Packets > 0 {
				err = fmt.Errorf("wyze: probe: no full picture in %s, packets: %d came, %d missing", lakeVideoTimeout, stats.Packets, stats.Missing)
			}
			c.fail(err)
			return nil, err
		}
	}

	p := &LakeProducer{conn: c, held: first, video: h265.AVCCToCodec(first.Payload)}
	p.sound = &core.Codec{Name: core.CodecPCMU, ClockRate: 8000, Channels: 1}
	p.Connection = core.Connection{
		ID: core.NewID(), FormatName: "wyze", Protocol: "lake", Transport: c,
		Medias: []*core.Media{
			{Kind: core.KindVideo, Direction: core.DirectionRecvonly, Codecs: []*core.Codec{p.video}},
			{Kind: core.KindAudio, Direction: core.DirectionRecvonly, Codecs: []*core.Codec{p.sound}},
		},
	}
	return p, nil
}

func (p *LakeProducer) Start() error {
	if p.held != nil {
		p.write(p.video, p.held)
		p.held = nil
	}
	stall := time.NewTimer(lakeStall)
	defer stall.Stop()
	for {
		select {
		case picture := <-p.conn.pictures:
			stall.Reset(lakeStall)
			p.write(p.video, picture)
		case sound := <-p.conn.sounds:
			p.write(p.sound, sound)
		case <-p.conn.done:
			return p.conn.err
		case <-stall.C:
			err := fmt.Errorf("wyze: lake: no video for %s", lakeStall)
			p.conn.fail(err)
			return err
		}
	}
}

func (p *LakeProducer) write(codec *core.Codec, packet *core.Packet) {
	for _, receiver := range p.Receivers {
		if receiver.Codec == codec {
			receiver.WriteRTP(packet)
		}
	}
}

// Stats counts what arrived since the connection began.
func (p *LakeProducer) Stats() tutk.Stats { return p.conn.stats() }

// Resending tells that lost packets are sent again.
func (p *LakeProducer) Resending() bool { return true }

// Size is what the camera was last asked for: 360p, SD, HD or 2k.
func (p *LakeProducer) Size() string {
	p.conn.mu.Lock()
	defer p.conn.mu.Unlock()
	return p.conn.size.name()
}

// SetQuality changes the size while the video is running. It takes the same query as
// NewLakeProducer.
func (p *LakeProducer) SetQuality(query url.Values) {
	c := p.conn
	c.mu.Lock()
	c.size.set(query.Get("size"))
	c.asked = 0
	c.mu.Unlock()
	go c.askSize()
}

func (c *lakeConn) stats() tutk.Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	o := &c.order
	return tutk.Stats{
		Frames: c.frames, Broken: c.broken, Packets: o.packets, Missing: o.missing, Late: o.late, Resent: o.resent, Twice: o.twice,
	}
}

func (c *lakeConn) fail(err error) {
	c.once.Do(func() {
		c.err = err
		close(c.done)
		if c.client != nil {
			_ = c.client.Close()
		}
		if c.pc != nil {
			_ = c.pc.Close()
		}
	})
}

// Close ends the connection. It's called by Stop.
func (c *lakeConn) Close() error {
	c.fail(errors.New("wyze: lake: closed"))
	return nil
}

func (c *lakeConn) connect() error {
	ctx, cancel := context.WithTimeout(context.Background(), lakeJoinTimeout)
	defer cancel()

	api, err := newLakeAPI()
	if err != nil {
		return err
	}
	if c.pc, err = api.NewPeerConnection(webrtc.Configuration{BundlePolicy: webrtc.BundlePolicyMaxBundle}); err != nil {
		return err
	}
	for _, kind := range []webrtc.RTPCodecType{webrtc.RTPCodecTypeAudio, webrtc.RTPCodecTypeVideo} {
		_, err = c.pc.AddTransceiverFromKind(kind, webrtc.RTPTransceiverInit{Direction: webrtc.RTPTransceiverDirectionRecvonly})
		if err != nil {
			return err
		}
	}
	c.pc.OnTrack(c.track)
	c.pc.OnConnectionStateChange(func(state webrtc.PeerConnectionState) {
		if state == webrtc.PeerConnectionStateFailed {
			go c.fail(errors.New("wyze: lake: the media connection was lost"))
		}
	})
	offer, err := c.pc.CreateOffer(nil)
	if err != nil {
		return err
	}
	// The gateway has a public address and learns ours, so the offer goes without.
	if err = c.pc.SetLocalDescription(offer); err != nil {
		return err
	}

	err = c.ask(func(cloud *Cloud) (err error) {
		c.session, err = cloud.LakeSession(c.mac, c.model)
		return err
	})
	if err != nil {
		return err
	}
	s := c.session
	cfg := &agora.Config{AppID: s.AppID, Channel: s.Channel, Token: s.Token, UID: s.UID, Codec: "h265"}
	switch s.Mode {
	case 0:
	case 7:
		cfg.EncryptionMode = "aes-128-gcm2"
	case 8:
		cfg.EncryptionMode = "aes-256-gcm2"
	default:
		return fmt.Errorf("wyze: lake: encryption mode %d isn't known", s.Mode)
	}
	if cfg.EncryptionMode != "" {
		cfg.EncryptionKey, cfg.EncryptionSalt = s.Key, s.Salt
	}
	if lakeConfig != nil {
		lakeConfig(cfg)
	}
	if c.client, err = agora.Dial(ctx, cfg, c.pc.LocalDescription().SDP); err != nil {
		return err
	}
	answer, err := c.client.Answer(nil)
	if err != nil {
		return err
	}
	if err = c.pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: answer}); err != nil {
		return fmt.Errorf("wyze: lake: %w", err)
	}
	go c.listen()
	go c.control()
	return nil
}

// listen handles the gateway's messages.
func (c *lakeConn) listen() {
	for e := range c.client.Events {
		switch e.Type {
		case "on_add_video_stream", "on_add_audio_stream":
			stream, ok := agora.ParseStream(e)
			if ok && c.isCamera(stream) {
				if err := c.subscribe(stream); err != nil {
					c.fail(err)
				}
			}
		case "on_user_offline":
			c.mu.Lock()
			watching := c.ssrc != 0 // it may leave from an earlier session, and come back
			c.mu.Unlock()
			if watching && e.UID() == c.session.DeviceUID {
				c.fail(errors.New("wyze: lake: the camera left"))
			}
		case "on_remove_stream":
			c.removed(e)
		case "on_p2p_lost":
			c.fail(errors.New("wyze: lake: the gateway lost the media connection"))
		case "on_user_banned":
			c.fail(errors.New("wyze: lake: thrown out by the gateway"))
		case "on_crypt_error":
			c.fail(errors.New("wyze: lake: the gateway can't decrypt the video"))
		case "on_token_privilege_will_expire":
			go c.renew()
		case "on_token_privilege_did_expire":
			c.fail(errors.New("wyze: lake: the token has expired"))
		}
	}
	c.fail(c.client.Err()) // nothing, if it was closed on purpose
}

func (c *lakeConn) isCamera(s agora.Stream) bool {
	return s.UID == c.session.DeviceUID || s.Kind == "audio" && s.UID == lakeSoundUID
}

func (c *lakeConn) removed(e agora.Event) {
	var m struct {
		SSRC uint32 `json:"ssrcId"`
	}
	_ = json.Unmarshal(e.Message, &m)
	c.mu.Lock()
	video := c.ssrc
	c.mu.Unlock()
	if m.SSRC != 0 && m.SSRC == video {
		c.fail(errors.New("wyze: lake: the camera stopped its video"))
	}
}

// subscribe asks for a stream, and tells our side of the connection about it.
func (c *lakeConn) subscribe(s agora.Stream) error {
	c.mu.Lock()
	for _, have := range c.streams {
		if have.Kind == s.Kind {
			c.mu.Unlock()
			if have.SSRC != s.SSRC && s.Kind == "video" {
				return errors.New("wyze: lake: the camera began anew")
			}
			return nil
		}
	}
	c.streams = append(c.streams, s)
	streams := append([]agora.Stream{}, c.streams...)
	if s.Kind == "video" {
		c.ssrc = s.SSRC
	}
	c.mu.Unlock()

	answer, err := c.client.Answer(streams)
	if err != nil {
		return err
	}
	offer, err := c.pc.CreateOffer(nil)
	if err != nil {
		return err
	}
	if err = c.pc.SetLocalDescription(offer); err != nil {
		return err
	}
	if err = c.pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: answer}); err != nil {
		return fmt.Errorf("wyze: lake: %w", err)
	}
	if err = c.client.Subscribe(s); err != nil {
		return err
	}
	if s.Kind == "video" {
		return c.client.KeepBest(s.UID)
	}
	return nil
}

// control sends the camera's commands, renews the token and watches the loss.
func (c *lakeConn) control() {
	c.tell(map[string]any{"cmd": "run_action", "action": "sight-safe::check-user", "params": map[string]any{"userId": c.session.UserID}})
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	woken, renewed := time.Now(), time.Now()
	for {
		var now time.Time
		select {
		case now = <-tick.C:
		case <-c.done:
			return
		}
		playing := c.playing.Load()
		wake := lakeWakeFast
		if playing {
			wake = lakeWakeSlow
		}
		if now.Sub(woken) >= wake {
			woken = now
			c.tell(map[string]any{"cmd": "run_action", "action": "sight-safe::check-user", "params": map[string]any{"userId": c.session.UserID}})
		}
		if now.Sub(renewed) >= lakeRenew {
			renewed = now
			go c.renew()
		}
		c.askPicture(now)
		if playing && c.sizeDue(now) {
			c.askSize()
		}
	}
}

func (c *lakeConn) renew() {
	var token string
	err := c.ask(func(cloud *Cloud) (err error) {
		token, err = cloud.RenewLake(c.mac, c.model, c.session.UID)
		return err
	})
	if err == nil {
		_ = c.client.Renew(token) // else the gateway says when it has expired
	}
}

// tell sends a command to the camera.
func (c *lakeConn) tell(command map[string]any) {
	b, _ := json.Marshal([]any{command})
	_ = c.client.Tell(b) // if this fails, listen gets the reason
}

func (c *lakeConn) askSize() {
	c.mu.Lock()
	size := c.size.name()
	c.asked++
	c.askedAt = time.Now()
	c.mu.Unlock()
	c.tell(map[string]any{"cmd": "set_property", "props": map[string]any{"camera::resolution": size}})
}

// sizeDue tells whether the camera should be asked for the size. It begins with 360p,
// and another viewer can change it.
func (c *lakeConn) sizeDue(now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	o := &c.order
	if c.size.check(now, tutk.Stats{Packets: o.packets, Missing: o.missing, Resent: o.resent}) {
		c.asked = 0
		return true
	}
	if c.size.fits(c.height) {
		c.asked = 0
		return false
	}
	wait := lakeAskSize
	if c.asked >= lakeAskSizeMost {
		wait = lakeAskSizeSlow
	}
	return c.asked == 0 || now.Sub(c.askedAt) >= wait
}

// askPicture asks for a full picture if one is needed.
func (c *lakeConn) askPicture(now time.Time) {
	c.mu.Lock()
	due := c.lost && c.ssrc != 0 && now.Sub(c.pliAt) >= askAgain
	ssrc := c.ssrc
	if due {
		c.pliAt = now
	}
	c.mu.Unlock()
	if due {
		_ = c.pc.WriteRTCP([]rtcp.Packet{&rtcp.PictureLossIndication{MediaSSRC: ssrc}})
	}
}

func (c *lakeConn) track(remote *webrtc.TrackRemote, receiver *webrtc.RTPReceiver) {
	go func() { // the interceptors only see what is read
		b := make([]byte, 1600)
		for {
			if _, _, err := receiver.Read(b); err != nil {
				return
			}
		}
	}()
	use := c.hear
	if remote.Kind() == webrtc.RTPCodecTypeVideo {
		use = c.assembler()
	}
	b := make([]byte, 1600)
	for {
		n, _, err := remote.Read(b)
		if err != nil {
			return
		}
		packet := &rtp.Packet{}
		if packet.Unmarshal(bytes.Clone(b[:n])) == nil && len(packet.Payload) > 0 {
			use(packet)
		} else if remote.Kind() == webrtc.RTPCodecTypeVideo {
			use(packet) // padding has a number too
		}
	}
}

func (c *lakeConn) hear(packet *rtp.Packet) {
	select {
	case c.sounds <- packet:
	case <-c.done:
	default: // nobody listens yet
	}
}

// assembler returns what makes pictures from video packets.
func (c *lakeConn) assembler() func(*rtp.Packet) {
	codec := &core.Codec{Name: core.CodecH265, ClockRate: 90000}
	depay := h265.RTPDepay(codec, c.picture)
	skip := true // until a picture begins
	var padding uint16
	return func(p *rtp.Packet) {
		c.mu.Lock()
		ready, gap := c.order.add(time.Now(), p)
		if gap {
			c.broken++
			c.lost = true
		}
		c.mu.Unlock()
		if gap {
			depay, skip = h265.RTPDepay(codec, c.picture), true
		}
		for _, packet := range ready {
			if len(packet.Payload) == 0 {
				padding++ // the numbers must go on without it
				continue
			}
			if skip && !startsPicture(packet.Payload) {
				continue
			}
			skip = false
			packet.SequenceNumber -= padding
			depay(packet)
		}
	}
}

func (c *lakeConn) picture(packet *rtp.Packet) {
	p := &core.Packet{Header: packet.Header, Payload: bytes.Clone(packet.Payload)}
	full := h265.IsKeyframe(p.Payload)
	c.mu.Lock()
	c.frames++
	if full {
		c.lost = false
		if h := pictureHeight(p.Payload); h > 0 {
			c.height = h
		}
	}
	c.mu.Unlock()
	if full {
		c.playing.Store(true)
	}
	select {
	case c.pictures <- p:
	case <-c.done:
	}
}

// pictureHeight reads the smaller side of the picture.
func pictureHeight(avcc []byte) int {
	for len(avcc) > 0 {
		size := annexb.AVCCNALUSize(avcc)
		if size == 0 || size > len(avcc) {
			return 0
		}
		if h265.NALUType(avcc) == h265.NALUTypeSPS {
			if sps := h265.DecodeSPS(avcc[4:size]); sps != nil {
				w, h := sps.Size()
				return int(min(w, h))
			}
		}
		avcc = avcc[size:]
	}
	return 0
}

// lakeSizes are the names the cameras know, best first, with the smallest height of
// each. On Pan v4, 2k is 3840x2160.
var lakeSizes = []struct {
	name  string
	least int
}{{"2k", 1440}, {"HD", 720}, {"SD", 361}, {"360p", 1}}

const (
	lakeHD      = 1 // the best that is used without being asked for: 4K is a lot for the internet
	sizeWindow  = 5 * time.Second
	sizeHeavy   = 0.10 // share of packets lost, sent again or not, that is too much
	sizeMissing = 0.02 // the same for those that never came
	sizeWait    = 30 * time.Second
	sizeWaitMax = 4 * time.Minute
	sizeAgain   = 2 * time.Minute
)

// lakeSizer chooses the size. These cameras have no bitrate to choose.
type lakeSizer struct {
	fixed  bool
	level  int // in lakeSizes
	since  time.Time
	base   tutk.Stats
	clean  time.Duration
	wait   time.Duration
	raised time.Time
}

func (s *lakeSizer) set(name string) {
	*s = lakeSizer{level: lakeHD, wait: sizeWait}
	for i, size := range lakeSizes {
		if size.name == name {
			s.fixed, s.level = true, i
		}
	}
}

func (s *lakeSizer) name() string { return lakeSizes[s.level].name }

func (s *lakeSizer) fits(height int) bool {
	return height >= lakeSizes[s.level].least && (s.level == 0 || height < lakeSizes[s.level-1].least)
}

// check returns true when the size changed.
func (s *lakeSizer) check(now time.Time, stats tutk.Stats) bool {
	if s.fixed {
		return false
	}
	if s.since.IsZero() {
		s.since, s.base = now, stats
	}
	if now.Sub(s.since) < sizeWindow {
		return false
	}
	missing := float64(stats.Missing - s.base.Missing)
	resent := float64(stats.Resent - s.base.Resent)
	all := float64(stats.Packets-s.base.Packets) + missing
	s.since, s.base = now, stats
	if missing > sizeMissing*all || missing+resent > sizeHeavy*all {
		s.clean = 0
		if s.level == len(lakeSizes)-1 {
			return false
		}
		if !s.raised.IsZero() && now.Sub(s.raised) < sizeAgain {
			s.wait = min(2*s.wait, sizeWaitMax)
		}
		s.level++
		return true
	}
	if s.clean += sizeWindow; s.clean < s.wait || s.level <= lakeHD {
		return false
	}
	s.level--
	s.clean, s.raised = 0, now
	return true
}
