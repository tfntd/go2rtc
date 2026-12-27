package wyze

import (
	"time"

	"github.com/pion/rtp"
)

const (
	orderWait  = 600 * time.Millisecond // how long the video waits for a lost packet
	orderLate  = 20 * time.Millisecond  // a packet later than this was sent again
	orderMost  = 4096                   // packets kept while waiting
	orderJump  = 8192                   // a step back by more than this is a new start
	hevcFUType = 49
	hevcAPType = 48
)

// orderer puts video packets in order. A lost packet is asked for again, and comes
// after many others.
type orderer struct {
	started bool
	next    uint16
	held    map[uint16]*rtp.Packet
	since   time.Time // when the first held one came

	packets, missing, late, resent, twice int
}

// add returns the packets that can be used now. gap tells that some before them are
// given up.
func (o *orderer) add(now time.Time, p *rtp.Packet) (ready []*rtp.Packet, gap bool) {
	if o.held == nil {
		o.held = map[uint16]*rtp.Packet{}
	}
	o.packets++
	step := int(int16(p.SequenceNumber - o.next))
	if !o.started || step < -orderJump {
		gap = o.started
		o.started, o.next = true, p.SequenceNumber
		clear(o.held)
		step = 0
	}
	switch {
	case step < 0:
		o.twice++ // or given up already
		return nil, gap
	case step > 0:
		if o.held[p.SequenceNumber] != nil {
			o.twice++
			return nil, gap
		}
		if len(o.held) == 0 {
			o.since = now
		}
		o.held[p.SequenceNumber] = p
		if now.Sub(o.since) < orderWait && len(o.held) < orderMost {
			return nil, gap
		}
		for o.held[o.next] == nil {
			o.next++
			o.missing++
		}
		return o.drain(now, nil), true
	}
	if len(o.held) > 0 {
		if now.Sub(o.since) > orderLate {
			o.resent++
		} else {
			o.late++
		}
	}
	o.next++
	return o.drain(now, []*rtp.Packet{p}), gap
}

func (o *orderer) drain(now time.Time, ready []*rtp.Packet) []*rtp.Packet {
	for o.held[o.next] != nil {
		ready = append(ready, o.held[o.next])
		delete(o.held, o.next)
		o.next++
	}
	o.since = now // for the next gap, if any
	return ready
}

// startsPicture tells whether an H265 packet is the first of a picture. After a gap,
// the rest of a damaged picture must not look like a complete one.
func startsPicture(payload []byte) bool {
	if len(payload) < 4 {
		return false
	}
	kind := payload[0] >> 1 & 0x3F
	switch {
	case kind == hevcFUType:
		return payload[2]&0x80 != 0 && (payload[2]&0x3F >= 32 || payload[3]&0x80 != 0)
	case kind == hevcAPType:
		if len(payload) < 7 {
			return false
		}
		return payload[4]>>1&0x3F >= 32 || payload[6]&0x80 != 0
	case kind < 32:
		return payload[2]&0x80 != 0 // first slice
	}
	return kind < 40 // parameters and the like; 40 is a suffix, after a picture
}
