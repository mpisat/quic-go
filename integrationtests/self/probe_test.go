package self_test

import (
	"context"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/congestion"
	"github.com/quic-go/quic-go/internal/wire"
	"github.com/quic-go/quic-go/monotime"
	"github.com/quic-go/quic-go/testutils/simnet"

	"github.com/stretchr/testify/require"
)

// probeCC is a congestion controller for padding probe tests: a fixed window
// and a token-bucket pacer. It checks, for each padding packet, the credit
// left after it.
type probeCC struct {
	mu        sync.Mutex
	window    congestion.ByteCount
	rate      congestion.ByteCount // pacer refill, bytes per second; 0: no pacing
	burst     congestion.ByteCount
	budget    congestion.ByteCount
	last      monotime.Time
	datagram  congestion.ByteCount
	inFlight  congestion.ByteCount
	probes    []congestion.PacketNumber
	freeAfter []congestion.ByteCount // window minus bytes in flight after each padding packet
	paceAfter []congestion.ByteCount // pacer budget after each padding packet
	noProbe   bool
}

func (c *probeCC) refill(now monotime.Time) {
	if c.rate == 0 {
		return
	}
	if !c.last.IsZero() {
		c.budget = min(c.burst, c.budget+c.rate*congestion.ByteCount(now.Sub(c.last))/congestion.ByteCount(time.Second))
	}
	c.last = now
}

func (c *probeCC) SetRTTStatsProvider(congestion.RTTStatsProvider) {}
func (c *probeCC) TimeUntilSend(congestion.ByteCount) monotime.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.rate == 0 || c.budget >= c.datagram {
		return 0
	}
	return c.last.Add(time.Duration((c.datagram - c.budget) * congestion.ByteCount(time.Second) / c.rate))
}
func (c *probeCC) HasPacingBudget(now monotime.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.refill(now)
	return c.rate == 0 || c.budget >= c.datagram
}
func (c *probeCC) OnPacketSent(t monotime.Time, inFlight congestion.ByteCount, _ congestion.PacketNumber, bytes congestion.ByteCount, _ bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.refill(t)
	c.budget = max(0, c.budget-bytes)
	c.inFlight = inFlight
}
func (c *probeCC) CanSend(inFlight congestion.ByteCount) bool { return inFlight < c.window }
func (c *probeCC) MaybeExitSlowStart()                        {}
func (c *probeCC) OnPacketAcked(congestion.PacketNumber, congestion.ByteCount, congestion.ByteCount, monotime.Time) {
}
func (c *probeCC) OnCongestionEvent(congestion.PacketNumber, congestion.ByteCount, congestion.ByteCount) {
}
func (c *probeCC) OnCongestionEventEx(congestion.ByteCount, monotime.Time, []congestion.AckedPacketInfo, []congestion.LostPacketInfo) {
}
func (c *probeCC) OnRetransmissionTimeout(bool) {}
func (c *probeCC) SetMaxDatagramSize(s congestion.ByteCount) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.datagram = s
}
func (c *probeCC) InSlowStart() bool                         { return false }
func (c *probeCC) InRecovery() bool                          { return false }
func (c *probeCC) GetCongestionWindow() congestion.ByteCount { return c.window }

func (c *probeCC) PacingBudget(now monotime.Time) congestion.ByteCount {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.rate == 0 {
		return 1 << 40
	}
	c.refill(now)
	return c.budget
}

func (c *probeCC) OnProbePacketSent(pn congestion.PacketNumber) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.probes = append(c.probes, pn)
	c.freeAfter = append(c.freeAfter, c.window-c.inFlight)
	paced := congestion.ByteCount(1 << 40)
	if c.rate != 0 {
		paced = c.budget
	}
	c.paceAfter = append(c.paceAfter, paced)
}

// probeCCWithoutProbe hides the probe support of a probeCC.
type probeCCWithoutProbe struct{ congestion.CongestionControlEx }

type probeLink struct {
	client, server *quic.Conn
	cc             *probeCC
}

// probeTestPadding is the padding size; with path MTU discovery off, full
// packets of other data are 1,280 bytes, so the size tells padding apart.
const probeTestPadding = 1200

// newProbeLink connects a client and a server over a simulated link with the
// given round trip; drop, when set, drops packets to the client.
func newProbeLink(t *testing.T, rtt time.Duration, cc *probeCC, drop func(p simnet.Packet) bool) probeLink {
	t.Helper()
	clientAddr := &net.UDPAddr{IP: net.ParseIP("1.0.0.1"), Port: 9001}
	serverAddr := &net.UDPAddr{IP: net.ParseIP("1.0.0.2"), Port: 9002}
	router := &directionAwareDroppingRouter{ClientAddr: clientAddr, ServerAddr: serverAddr, Drop: func(d direction, p simnet.Packet) bool {
		return drop != nil && d == directionToClient && !wire.IsLongHeaderPacket(p.Data[0]) && drop(p)
	}}
	n := &simnet.Simnet{Router: router}
	settings := simnet.NodeBiDiLinkSettings{Latency: rtt / 2}
	clientPacketConn := n.NewEndpoint(clientAddr, settings)
	t.Cleanup(func() { clientPacketConn.Close() })
	serverPacketConn := n.NewEndpoint(serverAddr, settings)
	t.Cleanup(func() { serverPacketConn.Close() })
	require.NoError(t, n.Start())
	t.Cleanup(func() { n.Close() })

	conf := &quic.Config{DisablePathMTUDiscovery: true}
	if cc != nil {
		conf.CongestionControl = func(size congestion.ByteCount) congestion.CongestionControl {
			cc.datagram = size
			if cc.noProbe {
				return probeCCWithoutProbe{cc}
			}
			return cc
		}
	}
	ln, err := quic.Listen(serverPacketConn, getTLSConfig(), getQuicConfig(conf))
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, err := quic.Dial(ctx, clientPacketConn, serverAddr, getTLSClientConfig(), getQuicConfig(&quic.Config{DisablePathMTUDiscovery: true}))
	require.NoError(t, err)
	t.Cleanup(func() { client.CloseWithError(0, "") })
	server, err := ln.Accept(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { server.CloseWithError(0, "") })
	// Let the handshake's last packets and ACKs settle.
	time.Sleep(time.Second)
	return probeLink{client: client, server: server, cc: cc}
}

func probeRequest(packets int) quic.ProbeRequest {
	// 2.75 Mbit/s on the wire: a 1,200-byte padding packet is 1,228 wire bytes
	// on IPv4, one about every 3.57 ms.
	return quic.ProbeRequest{Rate: 343750, Duration: 100 * time.Millisecond, Packets: packets, Size: probeTestPadding, ReservePackets: 2}
}

func paddingOf(record quic.ProbeRecord) []quic.ProbePacket {
	var padding []quic.ProbePacket
	for _, p := range record.Packets {
		if p.Padding {
			padding = append(padding, p)
		}
	}
	return padding
}

func TestProbeSendsTrainAndRecordsAcks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cc := &probeCC{window: 1 << 30}
		link := newProbeLink(t, 40*time.Millisecond, cc, nil)
		record, err := link.server.Probe(context.Background(), probeRequest(18))
		require.NoError(t, err)
		require.Empty(t, record.Abort)
		require.Equal(t, 28, record.HeaderBytes)
		padding := paddingOf(record)
		require.Len(t, padding, 18)
		var probes []congestion.PacketNumber
		for i, p := range padding {
			require.Equal(t, probeTestPadding, p.Bytes)
			require.GreaterOrEqual(t, p.Ack, 0, "padding packet %d acknowledged", i)
			require.False(t, p.Lost)
			if i > 0 {
				// One per slot: 1,228 wire bytes at 343,750 B/s is 3.57 ms.
				require.GreaterOrEqual(t, p.Sent-padding[i-1].Sent, 3572*time.Microsecond)
			}
			probes = append(probes, congestion.PacketNumber(p.Number))
		}
		require.Equal(t, probes, cc.probes, "the congestion controller is told exactly the padding packets")
		require.GreaterOrEqual(t, len(record.Acks), 4)
		var rtts int
		for _, a := range record.Acks {
			if a.RTT > 0 {
				rtts++
				require.GreaterOrEqual(t, a.RTT, 40*time.Millisecond)
			}
		}
		require.Positive(t, rtts)
	})
}

func TestProbeSendsMediaFirst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		link := newProbeLink(t, 40*time.Millisecond, &probeCC{window: 1 << 30}, nil)
		str, err := link.server.OpenUniStream()
		require.NoError(t, err)
		go link.client.AcceptUniStream(context.Background())
		go func() {
			time.Sleep(15 * time.Millisecond)
			str.Write(make([]byte, 20000))
		}()
		record, err := link.server.Probe(context.Background(), probeRequest(18))
		require.NoError(t, err)
		require.Empty(t, record.Abort)
		// The write's packets go out one after the other: no padding packet
		// between the first and the last of them.
		first, last, media := int64(-1), int64(-1), 0
		for _, p := range record.Packets {
			if !p.Padding && p.Bytes > 200 {
				if first < 0 {
					first = p.Number
				}
				last = p.Number
				media += p.Bytes
			}
		}
		require.Greater(t, media, 20000)
		for _, p := range paddingOf(record) {
			require.False(t, p.Number > first && p.Number < last, "padding packet %d among the media packets %d to %d", p.Number, first, last)
		}
	})
}

func TestProbeShortfallCountsMedia(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		link := newProbeLink(t, 40*time.Millisecond, &probeCC{window: 1 << 30}, nil)
		str, err := link.server.OpenUniStream()
		require.NoError(t, err)
		go link.client.AcceptUniStream(context.Background())
		// 34,375 wire bytes is the whole train's target; media of 20,000
		// bytes leaves room for about 12 padding packets.
		go func() {
			time.Sleep(time.Millisecond)
			str.Write(make([]byte, 20000))
		}()
		record, err := link.server.Probe(context.Background(), probeRequest(30))
		require.NoError(t, err)
		var wire, media int
		for _, p := range record.Packets {
			wire += p.Bytes + record.HeaderBytes
			if !p.Padding {
				media += p.Bytes
			}
		}
		require.Greater(t, media, 20000)
		padding := paddingOf(record)
		require.Less(t, len(padding), 30)
		require.Positive(t, len(padding))
		// At most one slot of wire bytes above the 100 ms target.
		require.LessOrEqual(t, wire, 34375+probeTestPadding+record.HeaderBytes)
	})
}

func TestProbeKeepsReserveInWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// A 400 ms round trip: no ACK frees the window during the train.
		cc := &probeCC{window: 12000}
		link := newProbeLink(t, 400*time.Millisecond, cc, nil)
		record, err := link.server.Probe(context.Background(), probeRequest(18))
		require.NoError(t, err)
		padding := paddingOf(record)
		require.NotEmpty(t, padding)
		require.Less(t, len(padding), 18, "the window stops the train short")
		for i, free := range cc.freeAfter {
			require.GreaterOrEqual(t, free, 2*cc.datagram, "padding packet %d leaves the reserve in the window", i)
		}
	})
}

func TestProbeKeepsReserveInPacer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// A pacer of 125,000 B/s (1 Mbit/s) with a 6,000-byte burst: slower
		// than the train, so the pacer stops it short.
		cc := &probeCC{window: 1 << 30, rate: 125000, burst: 6000, budget: 6000}
		link := newProbeLink(t, 40*time.Millisecond, cc, nil)
		record, err := link.server.Probe(context.Background(), probeRequest(18))
		require.NoError(t, err)
		require.NotEmpty(t, paddingOf(record))
		require.Less(t, len(paddingOf(record)), 18, "the pacer stops the train short")
		for i, budget := range cc.paceAfter {
			require.GreaterOrEqual(t, budget, 2*cc.datagram, "padding packet %d leaves the reserve in the pacer", i)
		}
	})
}

func TestProbeAbortsWhenMediaWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// The pacer lets about three packets go at once: a media write of
		// 30,000 bytes after the first padding packets has to wait for it.
		cc := &probeCC{window: 1 << 30, rate: 250000, burst: 12800, budget: 12800}
		link := newProbeLink(t, 40*time.Millisecond, cc, nil)
		str, err := link.server.OpenUniStream()
		require.NoError(t, err)
		go link.client.AcceptUniStream(context.Background())
		go func() {
			time.Sleep(15 * time.Millisecond)
			str.Write(make([]byte, 30000))
		}()
		record, err := link.server.Probe(context.Background(), probeRequest(18))
		require.NoError(t, err)
		require.Equal(t, quic.ProbeAbortMediaWaiting, record.Abort)
		require.NotEmpty(t, paddingOf(record))
	})
}

func TestProbeAbortsOnPaddingLoss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		var paddingSeen int
		drop := func(p simnet.Packet) bool {
			if len(p.Data) != probeTestPadding {
				return false
			}
			mu.Lock()
			defer mu.Unlock()
			paddingSeen++
			return paddingSeen == 3
		}
		link := newProbeLink(t, 40*time.Millisecond, &probeCC{window: 1 << 30}, drop)
		record, err := link.server.Probe(context.Background(), probeRequest(18))
		require.NoError(t, err)
		require.Equal(t, quic.ProbeAbortLoss, record.Abort)
		padding := paddingOf(record)
		require.Less(t, len(padding), 18, "the loss stops the train")
		require.True(t, padding[2].Lost)
		require.NotEmpty(t, record.Acks, "the ACKs of what was sent are still recorded")
	})
}

func TestProbeCancelled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		link := newProbeLink(t, 40*time.Millisecond, &probeCC{window: 1 << 30}, nil)
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			time.Sleep(20 * time.Millisecond)
			cancel()
		}()
		record, err := link.server.Probe(ctx, probeRequest(18))
		require.NoError(t, err)
		require.Equal(t, quic.ProbeAbortCancelled, record.Abort)
		require.Less(t, len(paddingOf(record)), 18)
	})
}

func TestProbeRefusals(t *testing.T) {
	t.Run("built-in controller", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			link := newProbeLink(t, 40*time.Millisecond, nil, nil)
			_, err := link.server.Probe(context.Background(), probeRequest(18))
			require.ErrorIs(t, err, quic.ErrProbeUnsupported)
		})
	})
	t.Run("controller without probe support", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			link := newProbeLink(t, 40*time.Millisecond, &probeCC{window: 1 << 30, noProbe: true}, nil)
			_, err := link.server.Probe(context.Background(), probeRequest(18))
			require.ErrorIs(t, err, quic.ErrProbeUnsupported)
		})
	})
	t.Run("busy", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			link := newProbeLink(t, 40*time.Millisecond, &probeCC{window: 1 << 30}, nil)
			first := make(chan error, 1)
			go func() {
				_, err := link.server.Probe(context.Background(), probeRequest(18))
				first <- err
			}()
			synctest.Wait()
			_, err := link.server.Probe(context.Background(), probeRequest(18))
			require.ErrorIs(t, err, quic.ErrProbeBusy)
			require.NoError(t, <-first)
			// Once the first train ended, another may run.
			_, err = link.server.Probe(context.Background(), probeRequest(18))
			require.NoError(t, err)
		})
	})
	t.Run("invalid", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			link := newProbeLink(t, 40*time.Millisecond, &probeCC{window: 1 << 30}, nil)
			_, err := link.server.Probe(context.Background(), quic.ProbeRequest{Rate: 1, Duration: time.Millisecond, Packets: 1, Size: 2000, ReservePackets: 2})
			require.ErrorIs(t, err, quic.ErrProbeInvalid)
			_, err = link.server.Probe(context.Background(), quic.ProbeRequest{Duration: time.Millisecond, Packets: 1, Size: 1200})
			require.ErrorIs(t, err, quic.ErrProbeInvalid)
		})
	})
}
