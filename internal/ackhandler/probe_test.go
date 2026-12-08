package ackhandler

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/congestion"
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

// recordingCC is a supplied controller with probe support that records the
// padding packets it is told about.
type recordingCC struct {
	probes []congestion.PacketNumber
	budget congestion.ByteCount
}

func (c *recordingCC) SetRTTStatsProvider(congestion.RTTStatsProvider)  {}
func (c *recordingCC) TimeUntilSend(congestion.ByteCount) monotime.Time { return 0 }
func (c *recordingCC) HasPacingBudget(monotime.Time) bool               { return true }
func (c *recordingCC) OnPacketSent(monotime.Time, congestion.ByteCount, congestion.PacketNumber, congestion.ByteCount, bool) {
}
func (c *recordingCC) CanSend(congestion.ByteCount) bool { return true }
func (c *recordingCC) MaybeExitSlowStart()               {}
func (c *recordingCC) OnPacketAcked(congestion.PacketNumber, congestion.ByteCount, congestion.ByteCount, monotime.Time) {
}
func (c *recordingCC) OnCongestionEvent(congestion.PacketNumber, congestion.ByteCount, congestion.ByteCount) {
}
func (c *recordingCC) OnCongestionEventEx(congestion.ByteCount, monotime.Time, []congestion.AckedPacketInfo, []congestion.LostPacketInfo) {
}
func (c *recordingCC) OnRetransmissionTimeout(bool)                    {}
func (c *recordingCC) SetMaxDatagramSize(congestion.ByteCount)         {}
func (c *recordingCC) InSlowStart() bool                               { return false }
func (c *recordingCC) InRecovery() bool                                { return false }
func (c *recordingCC) GetCongestionWindow() congestion.ByteCount       { return 100000 }
func (c *recordingCC) PacingBudget(monotime.Time) congestion.ByteCount { return c.budget }
func (c *recordingCC) OnProbePacketSent(pn congestion.PacketNumber)    { c.probes = append(c.probes, pn) }

func newProbeTestHandler(t *testing.T) (*sentPacketHandler, *recordingCC, *ProbeRecorder) {
	t.Helper()
	rttStats := utils.NewRTTStats()
	sph := NewSentPacketHandler(0, 1200, rttStats, &utils.ConnectionStats{}, true, false, nil, protocol.PerspectiveServer, nil, utils.DefaultLogger).(*sentPacketHandler)
	cc := &recordingCC{budget: 5000}
	sph.SetCongestionControl(func(congestion.ByteCount) congestion.CongestionControl { return cc }, 1200)
	rec := &ProbeRecorder{Recording: true}
	sph.SetProbeRecorder(rec)
	return sph, cc, rec
}

func sendProbeTestPacket(sph *sentPacketHandler, t monotime.Time, padding bool) protocol.PacketNumber {
	var packets packetTracker
	pn := sph.PopPacketNumber(protocol.PacketNumberSpaceAppData)
	sph.SentPacket(t, pn, protocol.InvalidPacketNumber, nil, []Frame{packets.NewPingFrame(pn)}, protocol.Encryption1RTT, protocol.ECT0, 1200, false, false)
	if padding {
		sph.ProbePacketSent(pn)
	}
	return pn
}

func TestProbeRecorderRecordsSendsAndAcks(t *testing.T) {
	sph, cc, rec := newProbeTestHandler(t)
	start := monotime.Now()
	media := sendProbeTestPacket(sph, start, false)
	pad1 := sendProbeTestPacket(sph, start.Add(time.Millisecond), true)
	pad2 := sendProbeTestPacket(sph, start.Add(2*time.Millisecond), true)
	rec.Recording = false
	after := sendProbeTestPacket(sph, start.Add(3*time.Millisecond), false)
	require.Equal(t, []congestion.PacketNumber{congestion.PacketNumber(pad1), congestion.PacketNumber(pad2)}, cc.probes)
	require.Len(t, rec.Packets, 3, "a packet sent after recording stopped is not recorded")
	require.False(t, rec.Packets[0].Padding)
	require.True(t, rec.Packets[1].Padding)
	require.True(t, rec.Packets[2].Padding)

	// One ACK for the media packet and the first padding packet together:
	// both share its arrival, and the RTT sample is the first padding packet's.
	_, err := sph.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(media, pad1)}, protocol.Encryption1RTT, start.Add(41*time.Millisecond))
	require.NoError(t, err)
	_, err = sph.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(media, pad1, pad2, after)}, protocol.Encryption1RTT, start.Add(50*time.Millisecond))
	require.NoError(t, err)
	require.Len(t, rec.Acks, 2)
	require.Equal(t, 0, rec.Packets[0].Ack)
	require.Equal(t, 0, rec.Packets[1].Ack)
	require.Equal(t, 1, rec.Packets[2].Ack)
	require.Equal(t, 40*time.Millisecond, rec.Acks[0].RTT)
	require.Equal(t, pad1, rec.Acks[0].RTTPacket)
	// The second ACK's largest acknowledged packet is not recorded: no RTT
	// sample of the train.
	require.Zero(t, rec.Acks[1].RTT)
	require.Equal(t, 3, rec.Resolved)
	require.Empty(t, rec.Abort)
}

func TestProbeRecorderAbortsOnPaddingLoss(t *testing.T) {
	sph, _, rec := newProbeTestHandler(t)
	start := monotime.Now()
	pns := []protocol.PacketNumber{
		sendProbeTestPacket(sph, start, false),
		sendProbeTestPacket(sph, start, true),
		sendProbeTestPacket(sph, start, false),
		sendProbeTestPacket(sph, start, false),
		sendProbeTestPacket(sph, start, false),
	}
	// The media packet pns[0] lost by the packet threshold does not abort.
	_, err := sph.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pns[3])}, protocol.Encryption1RTT, start.Add(10*time.Millisecond))
	require.NoError(t, err)
	require.True(t, rec.Packets[0].Lost)
	require.Empty(t, rec.Abort)
	// The padding packet pns[1] lost does.
	_, err = sph.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pns[3], pns[4])}, protocol.Encryption1RTT, start.Add(11*time.Millisecond))
	require.NoError(t, err)
	require.True(t, rec.Packets[1].Lost)
	require.Equal(t, ProbeAbortLoss, rec.Abort)
}

func TestProbeRecorderAbortsOnECNMark(t *testing.T) {
	sph, _, rec := newProbeTestHandler(t)
	start := monotime.Now()
	a := sendProbeTestPacket(sph, start, true)
	b := sendProbeTestPacket(sph, start, false)
	c := sendProbeTestPacket(sph, start, true)
	// CE marks reported before the train's first ACK are not the train's.
	_, err := sph.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(a), ECT0: 1, ECNCE: 7}, protocol.Encryption1RTT, start.Add(40*time.Millisecond))
	require.NoError(t, err)
	require.Empty(t, rec.Abort)
	// A mixed ACK of a media packet that raises the count is congestion on the path.
	_, err = sph.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(a, b), ECT0: 1, ECNCE: 8}, protocol.Encryption1RTT, start.Add(41*time.Millisecond))
	require.NoError(t, err)
	require.Equal(t, ProbeAbortECN, rec.Abort)
	require.True(t, rec.Acks[1].ECN)
	require.Equal(t, uint64(8), rec.Acks[1].CE)
	_ = c
}

func TestProbeRecorderAbortsOnMigration(t *testing.T) {
	sph, _, rec := newProbeTestHandler(t)
	sendProbeTestPacket(sph, monotime.Now(), true)
	sph.MigratedPath(monotime.Now(), 1200)
	require.Equal(t, ProbeAbortPathChanged, rec.Abort)
}

func TestProbeCredit(t *testing.T) {
	sph, cc, _ := newProbeTestHandler(t)
	sendProbeTestPacket(sph, monotime.Now(), false)
	pacing, free, ok := sph.ProbeCredit(monotime.Now())
	require.True(t, ok)
	require.Equal(t, protocol.ByteCount(cc.budget), pacing)
	require.Equal(t, protocol.ByteCount(100000-1200), free)

	// The built-in controller reports no pacing budget.
	builtin := NewSentPacketHandler(0, 1200, utils.NewRTTStats(), &utils.ConnectionStats{}, true, false, nil, protocol.PerspectiveServer, nil, utils.DefaultLogger)
	_, _, ok = builtin.ProbeCredit(monotime.Now())
	require.False(t, ok)
}

// Without a probe, or with one not recording, sending and acknowledging allocate nothing.
func TestProbeOffAddsNoAllocations(t *testing.T) {
	sph, _, _ := newProbeTestHandler(t)
	sph.SetProbeRecorder(nil)
	now := monotime.Now()
	frames := make([]Frame, 1)
	ack := &wire.AckFrame{AckRanges: make([]wire.AckRange, 1)}
	cycle := func() {
		pn := sph.PopPacketNumber(protocol.PacketNumberSpaceAppData)
		frames[0] = Frame{Frame: &wire.PingFrame{}}
		sph.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, frames, protocol.Encryption1RTT, protocol.ECT0, 1200, false, false)
		ack.AckRanges[0] = wire.AckRange{Smallest: pn, Largest: pn}
		now = now.Add(time.Millisecond)
		if _, err := sph.ReceivedAck(ack, protocol.Encryption1RTT, now); err != nil {
			t.Fatal(err)
		}
	}
	for range 100 {
		cycle()
	}
	withoutProbe := testing.AllocsPerRun(1000, cycle)
	sph.SetProbeRecorder(&ProbeRecorder{})
	withIdleRecorder := testing.AllocsPerRun(1000, cycle)
	t.Logf("allocations per send and ACK: %v without a probe, %v with an idle recorder", withoutProbe, withIdleRecorder)
	require.Zero(t, withoutProbe)
	require.Zero(t, withIdleRecorder)
}

// Review 1 (Codex astra), finding 11: the RTT sample a probe is judged on
// is corrected for the peer's reported ACK delay, as the connection's own
// estimate is (RFC 9002 section 5.3), never below the minimum.
func TestProbeRecorderRTTSampleExcludesAckDelay(t *testing.T) {
	sph, _, rec := newProbeTestHandler(t)
	sph.rttStats.SetMaxAckDelay(25 * time.Millisecond) // the peer's max_ack_delay
	start := monotime.Now()
	a := sendProbeTestPacket(sph, start, true)
	b := sendProbeTestPacket(sph, start.Add(time.Millisecond), true)
	_, err := sph.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(a)}, protocol.Encryption1RTT, start.Add(40*time.Millisecond))
	require.NoError(t, err)
	// 55 ms after b's send, 15 of them the peer's ACK delay.
	_, err = sph.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(a, b), DelayTime: 15 * time.Millisecond}, protocol.Encryption1RTT, start.Add(56*time.Millisecond))
	require.NoError(t, err)
	require.Equal(t, 40*time.Millisecond, rec.Acks[0].RTT)
	require.Equal(t, 40*time.Millisecond, rec.Acks[1].RTT, "the 15 ms ACK delay is not a rise in the round trip")
}

// Finding 10: ACK frames processed at one receive time are one arrival.
func TestProbeRecorderOneArrivalPerReceiveTime(t *testing.T) {
	sph, _, rec := newProbeTestHandler(t)
	start := monotime.Now()
	a := sendProbeTestPacket(sph, start, true)
	b := sendProbeTestPacket(sph, start.Add(time.Millisecond), true)
	at := start.Add(41 * time.Millisecond)
	_, err := sph.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(a)}, protocol.Encryption1RTT, at)
	require.NoError(t, err)
	_, err = sph.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(a, b)}, protocol.Encryption1RTT, at)
	require.NoError(t, err)
	require.Len(t, rec.Acks, 1)
	require.Equal(t, 0, rec.Packets[0].Ack)
	require.Equal(t, 0, rec.Packets[1].Ack)
}

// Finding 11: an ACK without ECN counts sets no CE baseline, so the CE
// marks of a later first ECN report are not the train's.
func TestProbeRecorderECNBaselineNeedsECNCounts(t *testing.T) {
	sph, _, rec := newProbeTestHandler(t)
	start := monotime.Now()
	a := sendProbeTestPacket(sph, start, true)
	b := sendProbeTestPacket(sph, start, true)
	_, err := sph.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(a)}, protocol.Encryption1RTT, start.Add(40*time.Millisecond))
	require.NoError(t, err)
	_, err = sph.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(a, b), ECT0: 10, ECNCE: 3}, protocol.Encryption1RTT, start.Add(41*time.Millisecond))
	require.NoError(t, err)
	require.Empty(t, rec.Abort)
}

// Finding 2: a migration after a loss ends the train's ownership of its
// evidence; the path change is the reason, not the loss.
func TestProbeRecorderMigrationAfterLoss(t *testing.T) {
	sph, _, rec := newProbeTestHandler(t)
	rec.Abort = ProbeAbortLoss
	sph.MigratedPath(monotime.Now(), 1200)
	require.Equal(t, ProbeAbortPathChanged, rec.Abort)
}

// Review round 2 (deepseek v4.1 flash, P3-2): the CE baseline is the first
// arrival's; ACK frames merged into that arrival set it, they are no rise.
func TestProbeRecorderECNBaselineIsTheFirstArrivals(t *testing.T) {
	sph, _, rec := newProbeTestHandler(t)
	start := monotime.Now()
	a := sendProbeTestPacket(sph, start, true)
	b := sendProbeTestPacket(sph, start, true)
	c := sendProbeTestPacket(sph, start, true)
	at := start.Add(40 * time.Millisecond)
	_, err := sph.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(a), ECT0: 5, ECNCE: 2}, protocol.Encryption1RTT, at)
	require.NoError(t, err)
	_, err = sph.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(a, b), ECT0: 6, ECNCE: 3}, protocol.Encryption1RTT, at)
	require.NoError(t, err)
	require.Empty(t, rec.Abort, "one arrival is no rise")
	_, err = sph.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(a, b, c), ECT0: 7, ECNCE: 4}, protocol.Encryption1RTT, start.Add(41*time.Millisecond))
	require.NoError(t, err)
	require.Equal(t, ProbeAbortECN, rec.Abort, "a later arrival's rise is")
}
