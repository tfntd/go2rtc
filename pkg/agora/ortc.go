package agora

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/pion/sdp/v3"
)

// The gateway doesn't take an SDP, but its parts as JSON, and answers the same way.

type ortc struct {
	ICE     iceParameters   `json:"iceParameters"`
	DTLS    dtlsParameters  `json:"dtlsParameters"`
	RTP     rtpCapabilities `json:"rtpCapabilities"`
	Version string          `json:"version,omitempty"`
}

type iceParameters struct {
	Ufrag      string         `json:"iceUfrag"`
	Pwd        string         `json:"icePwd"`
	Candidates []iceCandidate `json:"candidates,omitempty"`
}

type iceCandidate struct {
	Foundation string `json:"foundation"`
	IP         string `json:"ip"`
	Port       int    `json:"port"`
	Priority   uint32 `json:"priority"`
	Protocol   string `json:"protocol"`
	Type       string `json:"type"`
}

type dtlsParameters struct {
	Fingerprints []fingerprint `json:"fingerprints"`
	Role         string        `json:"role,omitempty"`
}

type fingerprint struct {
	Hash      string `json:"hashFunction,omitempty"`
	Algorithm string `json:"algorithm,omitempty"` // another name for it
	Value     string `json:"fingerprint"`
}

type rtpCapabilities struct {
	Send     *capabilities `json:"send,omitempty"`
	Recv     *capabilities `json:"recv,omitempty"`
	SendRecv *capabilities `json:"sendrecv,omitempty"`
}

type capabilities struct {
	AudioCodecs     []rtpCodec     `json:"audioCodecs"`
	AudioExtensions []rtpExtension `json:"audioExtensions"`
	VideoCodecs     []rtpCodec     `json:"videoCodecs"`
	VideoExtensions []rtpExtension `json:"videoExtensions"`
}

type rtpCodec struct {
	PayloadType int            `json:"payloadType"`
	Map         rtpMap         `json:"rtpMap"`
	Feedbacks   []rtcpFeedback `json:"rtcpFeedbacks"`
	Format      struct {
		Parameters map[string]any `json:"parameters"`
	} `json:"fmtp"`
}

type rtpMap struct {
	Name       string `json:"encodingName"`
	ClockRate  int    `json:"clockRate"`
	Parameters any    `json:"encodingParameters"` // the channels, null if there is one
}

type rtcpFeedback struct {
	Type      string `json:"type"`
	Parameter string `json:"parameter,omitempty"`
}

type rtpExtension struct {
	ID   int    `json:"entry"`
	Name string `json:"extensionName"`
}

func newCapabilities() *capabilities {
	return &capabilities{
		AudioCodecs: []rtpCodec{}, AudioExtensions: []rtpExtension{},
		VideoCodecs: []rtpCodec{}, VideoExtensions: []rtpExtension{},
	}
}

func (c *capabilities) of(kind string) (*[]rtpCodec, *[]rtpExtension) {
	if kind == "video" {
		return &c.VideoCodecs, &c.VideoExtensions
	}
	return &c.AudioCodecs, &c.AudioExtensions
}

// attribute looks in the media first, then in the session.
func attribute(sd *sdp.SessionDescription, md *sdp.MediaDescription, key string) string {
	if v, ok := md.Attribute(key); ok {
		return v
	}
	v, _ := sd.Attribute(key)
	return v
}

// parseOffer turns an offer that only receives into what the gateway takes.
func parseOffer(offer string) (*ortc, *sdp.SessionDescription, error) {
	sd := &sdp.SessionDescription{}
	if err := sd.UnmarshalString(offer); err != nil {
		return nil, nil, err
	}
	if len(sd.MediaDescriptions) == 0 {
		return nil, nil, errors.New("agora: offer without media")
	}
	first := sd.MediaDescriptions[0]
	hash, value, _ := strings.Cut(attribute(sd, first, "fingerprint"), " ")
	o := &ortc{
		ICE:     iceParameters{Ufrag: attribute(sd, first, "ice-ufrag"), Pwd: attribute(sd, first, "ice-pwd")},
		DTLS:    dtlsParameters{Fingerprints: []fingerprint{{Hash: hash, Value: value}}, Role: "client"},
		RTP:     rtpCapabilities{Send: newCapabilities(), Recv: newCapabilities()},
		Version: "2",
	}
	for _, md := range sd.MediaDescriptions {
		codecs, extensions := o.RTP.Recv.of(md.MediaName.Media)
		*codecs = append(*codecs, parseCodecs(md)...)
		for _, a := range md.Attributes {
			if a.Key != "extmap" {
				continue
			}
			id, name, _ := strings.Cut(a.Value, " ")
			id, _, _ = strings.Cut(id, "/")
			if n, err := strconv.Atoi(id); err == nil {
				*extensions = append(*extensions, rtpExtension{ID: n, Name: name})
			}
		}
	}
	return o, sd, nil
}

func parseCodecs(md *sdp.MediaDescription) []rtpCodec {
	var list []rtpCodec
	find := func(value string) (*rtpCodec, string) {
		id, rest, _ := strings.Cut(value, " ")
		n, _ := strconv.Atoi(id)
		for i := range list {
			if list[i].PayloadType == n {
				return &list[i], rest
			}
		}
		return nil, rest
	}
	for _, a := range md.Attributes {
		if a.Key != "rtpmap" {
			continue
		}
		id, rest, _ := strings.Cut(a.Value, " ")
		n, err := strconv.Atoi(id)
		parts := strings.Split(rest, "/")
		if err != nil || len(parts) < 2 {
			continue
		}
		codec := rtpCodec{PayloadType: n, Map: rtpMap{Name: parts[0]}, Feedbacks: []rtcpFeedback{}}
		codec.Map.ClockRate, _ = strconv.Atoi(parts[1])
		if len(parts) > 2 {
			codec.Map.Parameters = parts[2]
		}
		codec.Format.Parameters = map[string]any{}
		list = append(list, codec)
	}
	for _, a := range md.Attributes {
		switch a.Key {
		case "rtcp-fb":
			if codec, rest := find(a.Value); codec != nil {
				kind, parameter, _ := strings.Cut(rest, " ")
				codec.Feedbacks = append(codec.Feedbacks, rtcpFeedback{kind, parameter})
			}
		case "fmtp":
			if codec, rest := find(a.Value); codec != nil {
				for _, item := range strings.Split(rest, ";") {
					if key, value, ok := strings.Cut(strings.TrimSpace(item), "="); ok {
						codec.Format.Parameters[key] = value
					}
				}
			}
		}
	}
	return list
}

// Stream is a video or sound that a member of the channel sends.
type Stream struct {
	Kind  string // video or audio
	UID   int
	SSRC  uint32
	RTX   uint32 // for packets that are sent again, or 0
	CName string
}

// buildAnswer makes an SDP from the gateway's answer to the offer. WebRTC needs to
// know the streams, which only appear later: so this is called again for them.
func buildAnswer(offer *sdp.SessionDescription, remote *ortc, streams []Stream) (string, error) {
	if len(remote.DTLS.Fingerprints) == 0 || remote.ICE.Ufrag == "" {
		return "", errors.New("agora: the gateway's answer is incomplete")
	}
	caps := remote.RTP.SendRecv
	for _, c := range []*capabilities{remote.RTP.Send, remote.RTP.Recv} {
		if caps == nil || len(caps.VideoCodecs)+len(caps.AudioCodecs) == 0 {
			caps = c
		}
	}
	if caps == nil {
		caps = newCapabilities()
	}
	print := remote.DTLS.Fingerprints[0]
	hash := print.Hash
	if hash == "" {
		hash = print.Algorithm
	}
	if hash == "" {
		hash = "sha-256"
	}

	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\r\n", args...) }
	line("v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0")
	if group, ok := offer.Attribute("group"); ok {
		line("a=group:%s", group)
	}
	line("a=ice-lite")
	line("a=msid-semantic: WMS")

	for i, md := range offer.MediaDescriptions {
		kind := md.MediaName.Media
		have, extensions := caps.of(kind)
		codecs := common(parseCodecs(md), *have)
		var ids []string
		for _, codec := range codecs {
			ids = append(ids, strconv.Itoa(codec.PayloadType))
		}
		line("m=%s 9 UDP/TLS/RTP/SAVPF %s", kind, strings.Join(ids, " "))
		line("c=IN IP4 127.0.0.1")
		line("a=ice-ufrag:%s", remote.ICE.Ufrag)
		line("a=ice-pwd:%s", remote.ICE.Pwd)
		line("a=fingerprint:%s %s", hash, print.Value)
		line("a=setup:active") // the gateway begins the DTLS handshake
		mid, ok := md.Attribute("mid")
		if !ok {
			mid = strconv.Itoa(i)
		}
		line("a=mid:%s", mid)
		for _, c := range remote.ICE.Candidates {
			line("a=candidate:%s 1 %s %d %s %d typ %s", c.Foundation, c.Protocol, c.Priority, c.IP, c.Port, c.Type)
		}
		for _, a := range md.Attributes {
			if a.Key != "extmap" {
				continue
			}
			_, name, _ := strings.Cut(a.Value, " ")
			if slices.ContainsFunc(*extensions, func(e rtpExtension) bool { return e.Name == name }) {
				line("a=extmap:%s", a.Value)
			}
		}
		line("a=sendonly\r\na=rtcp-mux\r\na=rtcp-rsize")
		for _, codec := range codecs {
			writeCodec(line, codec)
		}
		for _, s := range streams {
			if s.Kind != kind {
				continue
			}
			cname := s.CName
			if cname == "" {
				cname = "agora"
			}
			line("a=msid:agora agora-%s", kind)
			if s.RTX != 0 {
				line("a=ssrc-group:FID %d %d", s.SSRC, s.RTX)
			}
			line("a=ssrc:%d cname:%s", s.SSRC, cname)
			line("a=ssrc:%d msid:agora agora-%s", s.SSRC, kind)
			if s.RTX != 0 {
				line("a=ssrc:%d cname:%s", s.RTX, cname)
				line("a=ssrc:%d msid:agora agora-%s", s.RTX, kind)
			}
			break // WebRTC takes one for each media
		}
	}
	return b.String(), nil
}

// common are the gateway's codecs that were offered. Without any, it's the offer:
// better to try than to give up.
func common(offered, have []rtpCodec) []rtpCodec {
	var list []rtpCodec
	for _, codec := range have {
		if slices.ContainsFunc(offered, func(c rtpCodec) bool {
			return strings.EqualFold(c.Map.Name, codec.Map.Name) && c.Map.ClockRate == codec.Map.ClockRate &&
				(c.PayloadType == codec.PayloadType || !strings.EqualFold(c.Map.Name, "rtx"))
		}) {
			list = append(list, codec)
		}
	}
	if len(list) == 0 {
		return offered
	}
	return list
}

func writeCodec(line func(string, ...any), codec rtpCodec) {
	id := codec.PayloadType
	if p := codec.Map.Parameters; p != nil && p != "" {
		line("a=rtpmap:%d %s/%d/%v", id, codec.Map.Name, codec.Map.ClockRate, p)
	} else {
		line("a=rtpmap:%d %s/%d", id, codec.Map.Name, codec.Map.ClockRate)
	}
	for _, f := range codec.Feedbacks {
		line("a=rtcp-fb:%s", strings.TrimSpace(fmt.Sprintf("%d %s %s", id, f.Type, f.Parameter)))
	}
	var parameters []string
	for key, value := range codec.Format.Parameters {
		if value != nil {
			parameters = append(parameters, fmt.Sprintf("%s=%v", key, value))
		}
	}
	if len(parameters) > 0 {
		slices.Sort(parameters)
		line("a=fmtp:%d %s", id, strings.Join(parameters, ";"))
	}
}
