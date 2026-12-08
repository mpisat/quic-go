package quic

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go/internal/ackhandler"
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
)

// A padding probe (moqdelivery, BWE step 3) adds a short train of PING and
// PADDING packets to what a connection sends, so that its ACKs show whether
// the path carries a higher rate. The padding never goes before other data,
// keeps a reserve free in the congestion window and the pacing budget, and
// stops at once when other data would have to wait behind it. The connection
// records the packets it sent during the train, padding and others, and the
// ACKs that came for them; the caller judges the record.

var (
	// ErrProbeUnsupported: the connection's congestion controller does not
	// report a pacing budget (congestion.CongestionControlProbe).
	ErrProbeUnsupported = errors.New("quic: congestion controller does not support a padding probe")
	// ErrProbeBusy: a probe is already running on the connection.
	ErrProbeBusy = errors.New("quic: a padding probe is already running")
	// ErrProbeInvalid: the request is out of range.
	ErrProbeInvalid = errors.New("quic: invalid padding probe request")
)

// Reasons in ProbeRecord.Abort.
const (
	// ProbeAbortLoss: a padding packet was declared lost.
	ProbeAbortLoss = ackhandler.ProbeAbortLoss
	// ProbeAbortECN: an ACK of the train reported more ECN-CE marks than the
	// train's first ACK.
	ProbeAbortECN = ackhandler.ProbeAbortECN
	// ProbeAbortPathChanged: the connection migrated to another path.
	ProbeAbortPathChanged = ackhandler.ProbeAbortPathChanged
	// ProbeAbortMediaWaiting: other data had to wait behind the padding: it
	// was queued behind a padding packet not yet written, or it could not be
	// sent for the congestion window or the pacer once padding had been sent.
	ProbeAbortMediaWaiting = "media_waiting"
	// ProbeAbortWriteFailed: the write of a padding packet failed.
	ProbeAbortWriteFailed = "write_failed"
	// ProbeAbortCancelled: the caller's context ended.
	ProbeAbortCancelled = "cancelled"
)

// A ProbeRequest is a padding probe's train.
type ProbeRequest struct {
	// Rate is the target wire rate, in bytes per second, IP and UDP headers
	// included. Other packets sent during the train count toward it: padding
	// fills only the shortfall.
	Rate uint64
	// Duration is the longest the train sends.
	Duration time.Duration
	// Packets is the number of padding packets the train intends to send.
	Packets int
	// Size is each padding packet's QUIC size, at most the connection's
	// current maximum packet size.
	Size int
	// ReservePackets is the number of maximum-size packets left free in both
	// the congestion window and the pacing budget after each padding packet.
	ReservePackets int
}

// A ProbeRecord is what a train sent and what came back for it.
type ProbeRecord struct {
	// Abort is why the train stopped sending before its end (ProbeAbort...);
	// empty when it sent its packets or its duration ran out.
	Abort string
	// HeaderBytes is the IP and UDP header size of each packet on the path:
	// 28 bytes on IPv4, 48 on IPv6.
	HeaderBytes int
	// Packets are the ack-eliciting packets sent from the train's start to
	// its last send, padding and others, in send order.
	Packets []ProbePacket
	// Acks are the ACK arrivals that newly acknowledged one of Packets.
	Acks []ProbeAck
}

// A ProbePacket is one packet sent during a train.
type ProbePacket struct {
	Number int64
	// Bytes is the packet's QUIC size.
	Bytes int
	// Sent is when it was sent, since the train's start.
	Sent    time.Duration
	Padding bool
	// Ack is the index in ProbeRecord.Acks of the arrival that acknowledged
	// it, -1 for none.
	Ack  int
	Lost bool
}

// A ProbeAck is one ACK arrival.
type ProbeAck struct {
	// At is when it arrived, since the train's start.
	At time.Duration
	// RTT is the round-trip sample the connection took at this ACK from
	// packet RTTPacket of the train; zero for none.
	RTT       time.Duration
	RTTPacket int64
	// CE is the ECN-CE count the ACK reported; ECN is whether it carried ECN
	// counts.
	CE  uint64
	ECN bool
}

// Probe sends a padding probe's train and returns its record once its ACKs
// are in: once every packet of the train is acknowledged or declared lost, or
// one smoothed round trip plus the peer's maximum ACK delay after its last
// padding packet. A train that the caller's context ends returns the record
// so far with ProbeAbortCancelled. A train that sent no padding returns at
// once.
func (c *Conn) Probe(ctx context.Context, req ProbeRequest) (ProbeRecord, error) {
	if req.Rate == 0 || req.Duration <= 0 || req.Packets <= 0 || req.Size < int(protocol.MinInitialPacketSize) || req.ReservePackets < 0 {
		return ProbeRecord{}, ErrProbeInvalid
	}
	t := &probeTrain{req: req, done: make(chan struct{})}
	c.probeMu.Lock()
	if c.probeBusy {
		c.probeMu.Unlock()
		return ProbeRecord{}, ErrProbeBusy
	}
	c.probeBusy, c.probeNext = true, t
	c.probeWanted.Store(true)
	c.probeMu.Unlock()
	c.scheduleSending()
	select {
	case <-t.done:
	case <-ctx.Done():
		t.cancelled.Store(true)
		c.scheduleSending()
		select {
		case <-t.done:
		case <-c.ctx.Done():
			return c.probeAfterClose(t)
		}
	case <-c.ctx.Done():
		return c.probeAfterClose(t)
	}
	return t.record, t.err
}

// probeAfterClose is a train's result once the connection's context ended.
// The run loop ends a running or requested train (probeClosed) before it
// cancels that context, so a train it has not ended was never taken.
func (c *Conn) probeAfterClose(t *probeTrain) (ProbeRecord, error) {
	select {
	case <-t.done:
		return t.record, t.err
	default:
		return ProbeRecord{}, context.Cause(c.ctx)
	}
}

// probeTrain is a running probe. Its fields are used on the run loop, except
// req, done and cancelled, and record and err once done is closed.
type probeTrain struct {
	req       ProbeRequest
	done      chan struct{}
	cancelled atomic.Bool
	record    ProbeRecord
	err       error

	rec      ackhandler.ProbeRecorder
	header   protocol.ByteCount
	start    monotime.Time
	interval time.Duration // a padding packet's wire size at Rate
	tried    int64         // the last slot a padding packet was tried in, -1 for none
	padding  int           // padding packets sent
	lastSent monotime.Time // the last padding packet's send time
	sending  bool
	feedback monotime.Time // the end of the wait for ACKs once sending ended
	abort    string
}

// probeStart takes a requested train onto the run loop.
func (c *Conn) probeStart(now monotime.Time) {
	// Without a request the run loop takes no lock.
	if !c.probeWanted.Swap(false) {
		return
	}
	c.probeMu.Lock()
	t := c.probeNext
	c.probeNext = nil
	c.probeMu.Unlock()
	if t == nil {
		return
	}
	c.probe = t
	if _, _, ok := c.sentPacketHandler.ProbeCredit(now); !ok {
		c.probeFinish(ErrProbeUnsupported)
		return
	}
	if protocol.ByteCount(t.req.Size) > c.maxPacketSize() {
		c.probeFinish(ErrProbeInvalid)
		return
	}
	t.header = 28
	if addr, ok := c.conn.RemoteAddr().(*net.UDPAddr); ok && addr.IP.To4() == nil {
		t.header = 48
	}
	wire := uint64(protocol.ByteCount(t.req.Size) + t.header)
	t.interval = time.Duration(wire * uint64(time.Second) / t.req.Rate)
	if t.interval <= 0 {
		c.probeFinish(ErrProbeInvalid)
		return
	}
	t.start, t.tried, t.sending = now, -1, true
	t.rec.Recording = true
	// Events of an earlier train's last padding packet are not this train's.
	c.sendQueue.PaddingEvents()
	c.sentPacketHandler.SetProbeRecorder(&t.rec)
}

// probeStep moves the running train on: it takes a requested one, and ends
// sending or the wait for ACKs when their time or an abort has come.
func (c *Conn) probeStep(now monotime.Time) {
	if c.probe == nil {
		c.probeStart(now)
		if c.probe == nil {
			return
		}
	}
	t := c.probe
	if t.cancelled.Load() {
		c.probeAbort(ProbeAbortCancelled)
		return
	}
	// Other data queued behind a padding packet, the last one included,
	// waited for the train.
	if behind, failed := c.sendQueue.PaddingEvents(); failed {
		c.probeAbort(ProbeAbortWriteFailed)
		return
	} else if behind {
		c.probeAbort(ProbeAbortMediaWaiting)
		return
	}
	// A loss or an ECN mark ends sending once; the train then waits for the
	// ACKs of what it sent. A path change after them ends it.
	if r := t.rec.Abort; r != "" && r != t.abort && (t.abort == "" || r == ProbeAbortPathChanged) {
		c.probeAbort(r)
		if c.probe != t {
			return
		}
	}
	if t.sending && !now.Before(t.start.Add(t.req.Duration)) {
		c.probeEndSending()
	}
	if c.probe == t && !t.sending && (!now.Before(t.feedback) || t.rec.Resolved == len(t.rec.Packets)) {
		c.probeFinish(nil)
	}
}

// probeAbort stops the train for reason. A loss or an ECN mark leaves the
// train waiting for the ACKs of what it sent; any other reason ends it now,
// and replaces a loss or an ECN mark found before: the train's evidence is
// no longer its own.
func (c *Conn) probeAbort(reason string) {
	t := c.probe
	if t.abort == "" || t.abort == ProbeAbortLoss || t.abort == ProbeAbortECN {
		t.abort = reason
	}
	if t.sending {
		c.probeEndSending()
	}
	if c.probe == t && reason != ProbeAbortLoss && reason != ProbeAbortECN {
		c.probeFinish(nil)
	}
}

// probeEndSending ends the train's sending; with no padding sent, the train ends.
func (c *Conn) probeEndSending() {
	t := c.probe
	t.sending = false
	t.rec.Recording = false
	if t.padding == 0 {
		c.probeFinish(nil)
		return
	}
	var maxAckDelay time.Duration
	if c.peerParams != nil {
		maxAckDelay = c.peerParams.MaxAckDelay
	}
	t.feedback = t.lastSent.Add(c.rttStats.SmoothedRTT() + maxAckDelay)
}

// probeFinish ends the running train with its record and err. With err the
// record still holds what the train sent, for the caller's charge. ACKs,
// losses and an ECN mark found after the wait for ACKs ended are not the
// train's, also when the run loop handled them before it saw that end.
func (c *Conn) probeFinish(err error) {
	t := c.probe
	c.probe = nil
	c.sentPacketHandler.SetProbeRecorder(nil)
	acks := len(t.rec.Acks)
	late := func(at monotime.Time) bool { return !t.feedback.IsZero() && at.After(t.feedback) }
	for acks > 0 && late(t.rec.Acks[acks-1].At) {
		acks--
	}
	if (t.abort == ProbeAbortLoss || t.abort == ProbeAbortECN) && late(t.rec.AbortAt) {
		t.abort = ""
	}
	t.record = ProbeRecord{Abort: t.abort, HeaderBytes: int(t.header), Packets: make([]ProbePacket, len(t.rec.Packets)), Acks: make([]ProbeAck, acks)}
	for i, p := range t.rec.Packets {
		ack := p.Ack
		if ack >= acks {
			ack = -1
		}
		t.record.Packets[i] = ProbePacket{Number: int64(p.Number), Bytes: int(p.Bytes), Sent: p.Sent.Sub(t.start), Padding: p.Padding, Ack: ack, Lost: p.Lost && !late(p.LostAt)}
	}
	for i, a := range t.rec.Acks[:acks] {
		t.record.Acks[i] = ProbeAck{At: a.At.Sub(t.start), RTT: a.RTT, RTTPacket: int64(a.RTTPacket), CE: a.CE, ECN: a.ECN}
	}
	t.err = err
	c.probeMu.Lock()
	c.probeBusy = false
	c.probeMu.Unlock()
	close(t.done)
}

// probeClosed ends a running or requested train when the connection closes.
func (c *Conn) probeClosed(err error) {
	if err == nil {
		err = net.ErrClosed
	}
	if c.probe != nil {
		c.probeFinish(err)
	}
	c.probeMu.Lock()
	t := c.probeNext
	c.probeNext = nil
	c.probeMu.Unlock()
	if t != nil {
		c.probe = t
		c.probeFinish(err)
	}
}

// probeDeadline is when the running train needs the run loop next: the start
// of its next untried padding slot while sending (unless slots is false), the
// end of its wait for ACKs after; zero for none.
func (c *Conn) probeDeadline(slots bool) monotime.Time {
	t := c.probe
	if t == nil {
		return 0
	}
	if !t.sending {
		return t.feedback
	}
	end := t.start.Add(t.req.Duration)
	if !slots {
		return end
	}
	return min(end, t.start.Add(time.Duration(t.tried+1)*t.interval))
}

// hasDataToSend reports stream, control or datagram data waiting to be sent.
func (c *Conn) hasDataToSend() bool {
	return c.framer.HasData() || c.datagramQueue != nil && c.datagramQueue.Peek() != nil
}

// probeCheckWaiting aborts a sending train under which other data waits for
// the congestion window or the pacer once padding has been sent.
func (c *Conn) probeCheckWaiting(now monotime.Time) {
	t := c.probe
	if t == nil || !t.sending || t.padding == 0 {
		return
	}
	if c.sentPacketHandler.SendMode(now) != ackhandler.SendAny && c.hasDataToSend() {
		c.probeAbort(ProbeAbortMediaWaiting)
	}
}

// probeSendPadding tries one padding packet per slot: it is sent when other
// data has gone first, the writer is idle, the congestion window and the
// pacer leave the reserve after it, and the train is short of its rate. A
// slot that cannot send is skipped, not made up later.
func (c *Conn) probeSendPadding(now monotime.Time) error {
	t := c.probe
	if t == nil || !t.sending {
		return nil
	}
	// The run loop's turn may have sent for a while since it read the clock.
	now = monotime.Now()
	if !now.Before(t.start.Add(t.req.Duration)) {
		return nil
	}
	slot := int64(now.Sub(t.start) / t.interval)
	if slot <= t.tried {
		return nil
	}
	t.tried = slot
	if c.hasDataToSend() || !c.sendQueue.Idle() || c.sentPacketHandler.SendMode(now) != ackhandler.SendAny {
		return nil
	}
	size := protocol.ByteCount(t.req.Size)
	need := size + protocol.ByteCount(t.req.ReservePackets)*c.maxPacketSize()
	if pacing, free, ok := c.sentPacketHandler.ProbeCredit(now); !ok || pacing < need || free < need {
		return nil
	}
	var sent protocol.ByteCount
	for _, p := range t.rec.Packets {
		sent += p.Bytes + t.header
	}
	if sent >= protocol.ByteCount(slot+1)*(size+t.header) {
		return nil
	}
	p, buf, err := c.packer.PackPaddingPacket(size, c.version)
	if err != nil {
		return err
	}
	ecn := c.sentPacketHandler.ECNMode(true)
	c.logShortHeaderPacket(p, ecn, buf.Len())
	c.registerPackedShortHeaderPacket(p, ecn, now)
	c.sentPacketHandler.ProbePacketSent(p.PacketNumber)
	c.sendQueue.SendPadding(buf, ecn)
	t.lastSent = now
	t.padding++
	if t.padding == t.req.Packets {
		c.probeEndSending()
	}
	return nil
}
