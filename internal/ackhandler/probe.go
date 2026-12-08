package ackhandler

import (
	"sort"
	"time"

	congestionExt "github.com/quic-go/quic-go/congestion"
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/wire"
)

// Reasons a ProbeRecorder sets in Abort.
const (
	// ProbeAbortLoss: a padding packet was declared lost.
	ProbeAbortLoss = "loss"
	// ProbeAbortECN: an ACK of the train reported more ECN-CE marks than the
	// train's first ACK.
	ProbeAbortECN = "ecn"
	// ProbeAbortPathChanged: the connection migrated to another path.
	ProbeAbortPathChanged = "path_changed"
)

// A ProbeRecorder records what a padding probe (quic.Conn.Probe) is judged on:
// the ack-eliciting 1-RTT packets sent while Recording, padding and others,
// the ACK arrivals that newly acknowledge one of them, and their losses.
// It is used on the connection's run loop only.
type ProbeRecorder struct {
	// Recording: packets sent now are recorded.
	Recording bool
	// Packets in send order, so in packet number order.
	Packets []ProbePacket
	// Acks in arrival order.
	Acks []ProbeAck
	// Abort is the first reason the train must stop sending at once
	// (ProbeAbortLoss, ProbeAbortECN, ProbeAbortPathChanged); empty for none.
	// A path change replaces a loss or an ECN mark: the train's evidence is
	// no longer the path's.
	Abort string
	// AbortAt is when Abort was set.
	AbortAt monotime.Time
	// Resolved counts the recorded packets acknowledged or declared lost.
	Resolved int
	firstCE  uint64
	ackedCE  bool
	// ceArrival is the arrival that set firstCE.
	ceArrival int
}

// ProbePacket is one recorded packet.
type ProbePacket struct {
	Number  protocol.PacketNumber
	Bytes   protocol.ByteCount
	Sent    monotime.Time
	Padding bool
	// Ack is the index in ProbeRecorder.Acks of the arrival that acknowledged
	// the packet, -1 while it has none.
	Ack  int
	Lost bool
	// LostAt is when the packet was declared lost.
	LostAt monotime.Time
}

// ProbeAck is one ACK arrival that newly acknowledged recorded packets.
type ProbeAck struct {
	At monotime.Time
	// RTT is the round-trip sample this ACK gave the connection, taken from
	// packet RTTPacket; zero when it gave none or the packet is not recorded.
	RTT       time.Duration
	RTTPacket protocol.PacketNumber
	// CE is the ECN-CE count the ACK reported; ECN is whether it carried ECN
	// counts at all.
	CE  uint64
	ECN bool
}

func (r *ProbeRecorder) index(pn protocol.PacketNumber) int {
	i := sort.Search(len(r.Packets), func(i int) bool { return r.Packets[i].Number >= pn })
	if i < len(r.Packets) && r.Packets[i].Number == pn {
		return i
	}
	return -1
}

func (r *ProbeRecorder) setAbort(reason string, now monotime.Time) {
	if r.Abort == "" || reason == ProbeAbortPathChanged {
		r.Abort, r.AbortAt = reason, now
	}
}

// acked records an ACK arrival: the newly acknowledged packets and, when the
// connection took an RTT sample from rttPacket at this ACK, that sample (net
// of the peer's ACK delay). ACK frames processed at one receive time are one
// arrival.
func (r *ProbeRecorder) acked(ack *wire.AckFrame, packets []packetWithPacketNumber, rcvTime monotime.Time, rtt time.Duration, rttPacket protocol.PacketNumber) {
	arrival := len(r.Acks)
	same := arrival > 0 && r.Acks[arrival-1].At == rcvTime
	if same {
		arrival--
	}
	newly := false
	for _, p := range packets {
		i := r.index(p.PacketNumber)
		if i < 0 || r.Packets[i].Ack >= 0 || r.Packets[i].Lost {
			continue
		}
		r.Packets[i].Ack = arrival
		r.Resolved++
		newly = true
	}
	if !newly {
		return
	}
	a := ProbeAck{At: rcvTime, CE: ack.ECNCE, ECN: ack.ECT0+ack.ECT1+ack.ECNCE > 0}
	if rtt > 0 && r.index(rttPacket) >= 0 {
		a.RTT, a.RTTPacket = rtt, rttPacket
	}
	if same {
		last := &r.Acks[arrival]
		if a.RTT > 0 {
			last.RTT, last.RTTPacket = a.RTT, a.RTTPacket
		}
		if a.ECN {
			last.CE, last.ECN = max(last.CE, a.CE), true
		}
		a = *last
	} else {
		r.Acks = append(r.Acks, a)
	}
	// The CE baseline is the train's first arrival that carries ECN counts;
	// frames merged into that arrival set it.
	if !a.ECN {
		return
	}
	if !r.ackedCE || r.ceArrival == arrival {
		r.firstCE, r.ackedCE, r.ceArrival = a.CE, true, arrival
	} else if a.CE > r.firstCE {
		r.setAbort(ProbeAbortECN, rcvTime)
	}
}

// lost records a packet declared lost at now.
func (r *ProbeRecorder) lost(pn protocol.PacketNumber, now monotime.Time) {
	i := r.index(pn)
	if i < 0 || r.Packets[i].Lost || r.Packets[i].Ack >= 0 {
		return
	}
	r.Packets[i].Lost, r.Packets[i].LostAt = true, now
	r.Resolved++
	if r.Packets[i].Padding {
		r.setAbort(ProbeAbortLoss, now)
	}
}

// SetProbeRecorder starts recording for a padding probe, or stops it (nil).
func (h *sentPacketHandler) SetProbeRecorder(r *ProbeRecorder) { h.probe = r }

// probeControl is the supplied congestion controller's probe support, nil
// when the built-in controller is in use or the supplied one has none.
func (h *sentPacketHandler) probeControl() congestionExt.CongestionControlProbe {
	var cc congestionExt.CongestionControl
	switch a := h.congestion.(type) {
	case *ccAdapterEx:
		cc = a.CC
	case *ccAdapter:
		cc = a.CC
	default:
		return nil
	}
	p, _ := cc.(congestionExt.CongestionControlProbe)
	return p
}

// ProbeCredit is the bytes the congestion controller lets the connection send
// at now: its pacing budget and the part of its window not in flight. ok is
// false when the controller does not report a pacing budget.
func (h *sentPacketHandler) ProbeCredit(now monotime.Time) (pacing, free protocol.ByteCount, ok bool) {
	p := h.probeControl()
	if p == nil {
		return 0, 0, false
	}
	if window := h.congestion.GetCongestionWindow(); window > h.bytesInFlight {
		free = window - h.bytesInFlight
	}
	return protocol.ByteCount(p.PacingBudget(now)), free, true
}

// ProbePacketSent marks packet pn, just sent with SentPacket, as a padding
// packet of the probe, for the recorder and the congestion controller.
func (h *sentPacketHandler) ProbePacketSent(pn protocol.PacketNumber) {
	if r := h.probe; r != nil {
		if i := r.index(pn); i >= 0 {
			r.Packets[i].Padding = true
		}
	}
	if p := h.probeControl(); p != nil {
		p.OnProbePacketSent(congestionExt.PacketNumber(pn))
	}
}
