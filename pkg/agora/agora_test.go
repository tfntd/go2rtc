package agora

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const testOffer = "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0 1\r\n" +
	"a=fingerprint:sha-256 AA:BB\r\n" +
	"m=audio 9 UDP/TLS/RTP/SAVPF 0\r\nc=IN IP4 0.0.0.0\r\na=mid:0\r\na=ice-ufrag:uf\r\na=ice-pwd:pw\r\na=rtpmap:0 PCMU/8000\r\na=recvonly\r\n" +
	"m=video 9 UDP/TLS/RTP/SAVPF 100 101\r\nc=IN IP4 0.0.0.0\r\na=mid:1\r\na=ice-ufrag:uf\r\na=ice-pwd:pw\r\n" +
	"a=rtpmap:100 H265/90000\r\na=rtcp-fb:100 nack\r\na=rtcp-fb:100 nack pli\r\na=rtpmap:101 rtx/90000\r\na=fmtp:101 apt=100\r\n" +
	"a=extmap:3 urn:example:twcc\r\na=extmap:4 urn:example:other\r\na=recvonly\r\n"

func TestOffer(t *testing.T) {
	o, _, err := parseOffer(testOffer)
	require.NoError(t, err)
	b, err := json.Marshal(o)
	require.NoError(t, err)
	require.JSONEq(t, `{
		"iceParameters":{"iceUfrag":"uf","icePwd":"pw"},
		"dtlsParameters":{"fingerprints":[{"hashFunction":"sha-256","fingerprint":"AA:BB"}],"role":"client"},
		"rtpCapabilities":{
			"send":{"audioCodecs":[],"audioExtensions":[],"videoCodecs":[],"videoExtensions":[]},
			"recv":{
				"audioCodecs":[{"payloadType":0,"rtpMap":{"encodingName":"PCMU","clockRate":8000,"encodingParameters":null},"rtcpFeedbacks":[],"fmtp":{"parameters":{}}}],
				"audioExtensions":[],
				"videoCodecs":[
					{"payloadType":100,"rtpMap":{"encodingName":"H265","clockRate":90000,"encodingParameters":null},
					 "rtcpFeedbacks":[{"type":"nack"},{"type":"nack","parameter":"pli"}],"fmtp":{"parameters":{}}},
					{"payloadType":101,"rtpMap":{"encodingName":"rtx","clockRate":90000,"encodingParameters":null},
					 "rtcpFeedbacks":[],"fmtp":{"parameters":{"apt":"100"}}}],
				"videoExtensions":[{"entry":3,"extensionName":"urn:example:twcc"},{"entry":4,"extensionName":"urn:example:other"}]}},
		"version":"2"}`, string(b))
}

func TestAnswer(t *testing.T) {
	_, offer, err := parseOffer(testOffer)
	require.NoError(t, err)
	var remote ortc
	require.NoError(t, json.Unmarshal([]byte(`{
		"iceParameters":{"iceUfrag":"ru","icePwd":"rp","candidates":[{"foundation":"f","ip":"192.0.2.1","port":4000,"priority":5,"protocol":"udp","type":"host"}]},
		"dtlsParameters":{"fingerprints":[{"algorithm":"sha-256","fingerprint":"CC:DD"}],"role":"server"},
		"rtpCapabilities":{"sendrecv":{
			"audioCodecs":[{"payloadType":0,"rtpMap":{"encodingName":"PCMU","clockRate":8000}},{"payloadType":111,"rtpMap":{"encodingName":"opus","clockRate":48000,"encodingParameters":2}}],
			"videoCodecs":[{"payloadType":96,"rtpMap":{"encodingName":"H264","clockRate":90000}},{"payloadType":100,"rtpMap":{"encodingName":"h265","clockRate":90000}},
				{"payloadType":101,"rtpMap":{"encodingName":"rtx","clockRate":90000},"fmtp":{"parameters":{"apt":100}}}],
			"videoExtensions":[{"entry":9,"extensionName":"urn:example:twcc"}]}}}`), &remote))

	answer, err := buildAnswer(offer, &remote, nil)
	require.NoError(t, err)
	for _, line := range []string{
		"a=group:BUNDLE 0 1", "a=ice-lite", "a=ice-ufrag:ru", "a=fingerprint:sha-256 CC:DD", "a=setup:active",
		"a=candidate:f 1 udp 5 192.0.2.1 4000 typ host", "m=audio 9 UDP/TLS/RTP/SAVPF 0", "m=video 9 UDP/TLS/RTP/SAVPF 100 101",
		"a=extmap:3 urn:example:twcc", "a=fmtp:101 apt=100", "a=sendonly",
	} {
		require.Contains(t, answer, line+"\r\n")
	}
	require.NotContains(t, answer, "a=ssrc")
	require.NotContains(t, answer, "H264")
	require.NotContains(t, answer, "urn:example:other")

	answer, err = buildAnswer(offer, &remote, []Stream{{Kind: "video", UID: 1, SSRC: 7, RTX: 8}})
	require.NoError(t, err)
	audio, video, _ := strings.Cut(answer, "m=video")
	require.NotContains(t, audio, "a=ssrc")
	require.Contains(t, video, "a=ssrc-group:FID 7 8\r\n")

	_, err = buildAnswer(offer, &ortc{}, nil)
	require.Error(t, err)
}

func TestGateways(t *testing.T) {
	list, err := parseGateways([]byte(`{"enter_ts":5,"opid":6,"detail":{"19":"sha-256 AA;sha-256 BB"},"response_body":[
		{"buffer":{"code":0,"flag":4194310,"edges_services":[{"ip":"192.0.2.9","port":1}]}},
		{"buffer":{"code":0,"flag":4096,"uid":4294967295,"cid":3,"cert":"ticket","cname":"ch","edges_services":[{"ip":"192.0.2.1","port":4700},{"ip":"192.0.2.2","port":4701}]}}]}`))
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, "192-0-2-2.edge.agora.io:4701", list[1].host)
	require.Equal(t, "sha-256 BB", list[1].fingerprint)
	require.Equal(t, "ticket", list[0].answer["ticket"])

	_, err = parseGateways([]byte(`{"response_body":[{"buffer":{"code":9,"flag":4096}}]}`))
	require.ErrorContains(t, err, "code 9")
}

func TestPublished(t *testing.T) {
	events := published([]byte(`{"ortc":{},"users":[{"uid":1,"ssrcId":7,"rtxSsrcId":8,"cname":"c"},{"uid":3,"ssrcId":9,"audio":true},{"uid":4}]}`))
	require.Len(t, events, 2)
	video, ok := ParseStream(events[0])
	require.True(t, ok)
	require.Equal(t, Stream{Kind: "video", UID: 1, SSRC: 7, RTX: 8, CName: "c"}, video)
	sound, ok := ParseStream(events[1])
	require.True(t, ok)
	require.Equal(t, "audio", sound.Kind)
}

func TestSealKey(t *testing.T) {
	a, err := sealKey("secret")
	require.NoError(t, err)
	b, _ := sealKey("secret")
	require.Len(t, a, 172) // 128 bytes
	require.NotEqual(t, a, b)
}
