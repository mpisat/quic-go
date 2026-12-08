package quic

import (
	"net"
	"sync/atomic"

	"github.com/quic-go/quic-go/internal/protocol"
)

type sender interface {
	Send(p *packetBuffer, gsoSize uint16, ecn protocol.ECN)
	// SendPadding queues one padding packet of a probe (Conn.Probe).
	SendPadding(p *packetBuffer, ecn protocol.ECN)
	// Idle reports that nothing is queued or being written.
	Idle() bool
	// PaddingEvents reports, and clears, whether a packet was queued behind a
	// padding packet not yet written, and whether a padding write failed.
	PaddingEvents() (queuedBehind, writeFailed bool)
	SendProbe(*packetBuffer, net.Addr, packetInfo)
	Run() error
	WouldBlock() bool
	Available() <-chan struct{}
	Close()
}

type queueEntry struct {
	buf     *packetBuffer
	gsoSize uint16
	ecn     protocol.ECN
	padding bool
}

type sendQueue struct {
	queue       chan queueEntry
	closeCalled chan struct{} // runStopped when Close() is called
	runStopped  chan struct{} // runStopped when the run loop returns
	available   chan struct{}
	conn        sendConn

	// pending counts the entries queued and not yet written.
	pending atomic.Int32
	// paddingPending: a padding packet is queued and not yet written.
	paddingPending atomic.Bool
	// queuedBehind: a packet was queued while paddingPending.
	queuedBehind atomic.Bool
	// paddingFailed: the write of a padding packet failed.
	paddingFailed atomic.Bool
}

var _ sender = &sendQueue{}

const sendQueueCapacity = 8

func newSendQueue(conn sendConn) sender {
	return &sendQueue{
		conn:        conn,
		runStopped:  make(chan struct{}),
		closeCalled: make(chan struct{}),
		available:   make(chan struct{}, 1),
		queue:       make(chan queueEntry, sendQueueCapacity),
	}
}

// Send sends out a packet. It's guaranteed to not block.
// Callers need to make sure that there's actually space in the send queue by calling WouldBlock.
// Otherwise Send will panic.
func (h *sendQueue) Send(p *packetBuffer, gsoSize uint16, ecn protocol.ECN) {
	if h.paddingPending.Load() {
		h.queuedBehind.Store(true)
	}
	h.enqueue(queueEntry{buf: p, gsoSize: gsoSize, ecn: ecn})
}

func (h *sendQueue) SendPadding(p *packetBuffer, ecn protocol.ECN) {
	h.paddingPending.Store(true)
	h.enqueue(queueEntry{buf: p, ecn: ecn, padding: true})
}

func (h *sendQueue) Idle() bool { return h.pending.Load() == 0 }

func (h *sendQueue) PaddingEvents() (queuedBehind, writeFailed bool) {
	return h.queuedBehind.Swap(false), h.paddingFailed.Swap(false)
}

func (h *sendQueue) enqueue(e queueEntry) {
	h.pending.Add(1)
	select {
	case h.queue <- e:
		// clear available channel if we've reached capacity
		if len(h.queue) == sendQueueCapacity {
			select {
			case <-h.available:
			default:
			}
		}
	case <-h.runStopped:
		h.pending.Add(-1)
	default:
		panic("sendQueue.Send would have blocked")
	}
}

func (h *sendQueue) SendProbe(p *packetBuffer, addr net.Addr, info packetInfo) {
	h.conn.WriteTo(p.Data, addr, info)
}

func (h *sendQueue) WouldBlock() bool {
	return len(h.queue) == sendQueueCapacity
}

func (h *sendQueue) Available() <-chan struct{} {
	return h.available
}

func (h *sendQueue) Run() error {
	defer close(h.runStopped)
	var shouldClose bool
	for {
		if shouldClose && len(h.queue) == 0 {
			return nil
		}
		select {
		case <-h.closeCalled:
			h.closeCalled = nil // prevent this case from being selected again
			// make sure that all queued packets are actually sent out
			shouldClose = true
		case e := <-h.queue:
			err := h.conn.Write(e.buf.Data, e.gsoSize, e.ecn)
			if e.padding {
				if err != nil {
					h.paddingFailed.Store(true)
				}
				h.paddingPending.Store(false)
			}
			h.pending.Add(-1)
			if err != nil {
				// This additional check enables:
				// 1. Checking for "datagram too large" message from the kernel, as such,
				// 2. Path MTU discovery,and
				// 3. Eventual detection of loss PingFrame.
				if !isSendMsgSizeErr(err) {
					return err
				}
			}
			e.buf.Release()
			select {
			case h.available <- struct{}{}:
			default:
			}
		}
	}
}

func (h *sendQueue) Close() {
	close(h.closeCalled)
	// wait until the run loop returned
	<-h.runStopped
}
