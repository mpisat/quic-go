package quic

import (
	"errors"
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/ackhandler"
	mockackhandler "github.com/quic-go/quic-go/internal/mocks/ackhandler"
	"github.com/quic-go/quic-go/internal/monotime"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// probeTestConn is a Conn with only what a train's state machine uses
// (probeStep, probeAbort, probeFinish): the send queue's padding events and
// the sent packet handler's recorder.
func probeTestConn(t *testing.T, behind, failed bool) (*Conn, *probeTrain, monotime.Time) {
	t.Helper()
	ctrl := gomock.NewController(t)
	sender := NewMockSender(ctrl)
	sender.EXPECT().PaddingEvents().Return(behind, failed).AnyTimes()
	sph := mockackhandler.NewMockSentPacketHandler(ctrl)
	sph.EXPECT().SetProbeRecorder(gomock.Any()).AnyTimes()
	start := monotime.Now()
	tr := &probeTrain{req: ProbeRequest{Duration: 100 * time.Millisecond}, done: make(chan struct{}), start: start, header: 28, padding: 18,
		lastSent: start.Add(90 * time.Millisecond), feedback: start.Add(155 * time.Millisecond)}
	tr.rec.Packets = []ackhandler.ProbePacket{{Number: 1, Bytes: 1200, Sent: start, Padding: true, Ack: 0}, {Number: 2, Bytes: 1200, Sent: start.Add(90 * time.Millisecond), Padding: true, Ack: 1}}
	tr.rec.Acks = []ackhandler.ProbeAck{{At: start.Add(41 * time.Millisecond)}, {At: start.Add(156 * time.Millisecond)}}
	tr.rec.Resolved = 2
	return &Conn{sendQueue: sender, sentPacketHandler: sph, probe: tr}, tr, start
}

// Review 1 (Codex astra), finding 1: evidence after the feedback deadline
// (last send + SRTT + max_ack_delay) is not the train's, also when the run
// loop handles it before it sees the deadline.
func TestProbeRecordEndsAtTheFeedbackDeadline(t *testing.T) {
	c, tr, start := probeTestConn(t, false, false)
	c.probeStep(start.Add(156 * time.Millisecond))
	requireProbeDone(t, tr)
	require.Len(t, tr.record.Acks, 1, "the ACK 1 ms after the deadline is not recorded")
	require.Equal(t, 0, tr.record.Packets[0].Ack)
	require.Equal(t, -1, tr.record.Packets[1].Ack)
}

// Finding 2: a cancellation, a write failure or waiting media after a loss
// or an ECN mark is the train's reason: its evidence is no longer owned.
func TestProbeLaterAbortReplacesLoss(t *testing.T) {
	for _, tc := range []struct {
		name           string
		behind, failed bool
		cancel         bool
		want           string
	}{
		{"cancelled", false, false, true, ProbeAbortCancelled},
		{"write failed", false, true, false, ProbeAbortWriteFailed},
		{"media waiting", true, false, false, ProbeAbortMediaWaiting},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, tr, start := probeTestConn(t, tc.behind, tc.failed)
			tr.rec.Resolved = 1
			tr.abort = ProbeAbortLoss
			tr.cancelled.Store(tc.cancel)
			c.probeStep(start.Add(120 * time.Millisecond))
			requireProbeDone(t, tr)
			require.Equal(t, tc.want, tr.record.Abort)
		})
	}
}

// Finding 5: media queued behind the last padding packet, after the train
// stopped sending, makes the train inconclusive.
func TestProbeMediaBehindTheLastPaddingPacket(t *testing.T) {
	c, tr, start := probeTestConn(t, true, false)
	tr.rec.Resolved = 1
	c.probeStep(start.Add(100 * time.Millisecond))
	requireProbeDone(t, tr)
	require.Equal(t, ProbeAbortMediaWaiting, tr.record.Abort)
}

// Finding 3: a train the connection's end stops returns what it sent, so the
// caller charges the padding that went out.
func TestProbeClosedKeepsTheRecord(t *testing.T) {
	c, tr, _ := probeTestConn(t, false, false)
	closed := errors.New("closed")
	c.probeClosed(closed)
	requireProbeDone(t, tr)
	require.ErrorIs(t, tr.err, closed)
	require.Len(t, tr.record.Packets, 2)
}

func requireProbeDone(t *testing.T, tr *probeTrain) {
	t.Helper()
	select {
	case <-tr.done:
	default:
		t.Fatal("the train has not finished")
	}
}

// Review round 2 (Codex astra, P1-1): a loss or an ECN mark found after the
// feedback deadline is not the train's evidence either.
func TestProbeLateLossOrECNIsNotTheTrains(t *testing.T) {
	for _, reason := range []string{ProbeAbortLoss, ProbeAbortECN} {
		t.Run(reason, func(t *testing.T) {
			c, tr, start := probeTestConn(t, false, false)
			late := start.Add(156 * time.Millisecond)
			tr.rec.Abort, tr.rec.AbortAt = reason, late
			if reason == ProbeAbortLoss {
				tr.rec.Packets[1].Ack, tr.rec.Packets[1].Lost, tr.rec.Packets[1].LostAt = -1, true, late
				tr.rec.Acks = tr.rec.Acks[:1]
			}
			c.probeStep(late)
			requireProbeDone(t, tr)
			require.Empty(t, tr.record.Abort)
			require.False(t, tr.record.Packets[1].Lost)
		})
	}
}
