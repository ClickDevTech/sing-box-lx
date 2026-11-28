package v2raymkcp

import (
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

// The reliability layer below is a line-by-line port of Xray-core
// transport/internet/kcp (connection.go, sending.go, receiving.go, output.go)
// with Xray's pooled buffers replaced by plain byte slices. Timers, windows and
// state transitions must stay identical: the peer is an Xray server and
// divergence shows up as stalls, not as errors.

var errClosedConnection = E.New("mkcp: connection closed")

type state int32

func (s state) is(states ...state) bool {
	for _, candidate := range states {
		if s == candidate {
			return true
		}
	}
	return false
}

const (
	stateActive          state = 0
	stateReadyToClose    state = 1
	statePeerClosed      state = 2
	stateTerminating     state = 3
	statePeerTerminating state = 4
	stateTerminated      state = 5
)

func nowMillisec() int64 {
	now := time.Now()
	return now.Unix()*1000 + int64(now.Nanosecond()/1000000)
}

type roundTripInfo struct {
	sync.RWMutex
	variation        uint32
	srtt             uint32
	rto              uint32
	minRtt           uint32
	updatedTimestamp uint32
}

func (info *roundTripInfo) updatePeerRTO(rto uint32, current uint32) {
	info.Lock()
	defer info.Unlock()
	if current-info.updatedTimestamp < 3000 {
		return
	}
	info.updatedTimestamp = current
	info.rto = rto
}

func (info *roundTripInfo) update(rtt uint32, current uint32) {
	if rtt > 0x7FFFFFFF {
		return
	}
	info.Lock()
	defer info.Unlock()

	// https://tools.ietf.org/html/rfc6298
	if info.srtt == 0 {
		info.srtt = rtt
		info.variation = rtt / 2
	} else {
		delta := rtt - info.srtt
		if info.srtt > rtt {
			delta = info.srtt - rtt
		}
		info.variation = (3*info.variation + delta) / 4
		info.srtt = (7*info.srtt + rtt) / 8
		if info.srtt < info.minRtt {
			info.srtt = info.minRtt
		}
	}
	var rto uint32
	if info.minRtt < 4*info.variation {
		rto = info.srtt + 4*info.variation
	} else {
		rto = info.srtt + info.variation
	}
	if rto > 10000 {
		rto = 10000
	}
	info.rto = rto * 5 / 4
	info.updatedTimestamp = current
}

func (info *roundTripInfo) timeout() uint32 {
	info.RLock()
	defer info.RUnlock()
	return info.rto
}

// updater runs updateFunc every interval on at most one goroutine while
// shouldContinue holds; wakeUp starts it again after it went idle.
type updater struct {
	interval        atomic.Int64
	shouldContinue  func() bool
	shouldTerminate func() bool
	updateFunc      func()
	token           chan struct{}
}

func newUpdater(interval uint32, shouldContinue func() bool, shouldTerminate func() bool, updateFunc func()) *updater {
	u := &updater{
		shouldContinue:  shouldContinue,
		shouldTerminate: shouldTerminate,
		updateFunc:      updateFunc,
		token:           make(chan struct{}, 1),
	}
	u.interval.Store(int64(time.Duration(interval) * time.Millisecond))
	u.token <- struct{}{}
	return u
}

func (u *updater) wakeUp() {
	select {
	case <-u.token:
		go u.run()
	default:
	}
}

func (u *updater) run() {
	defer func() { u.token <- struct{}{} }()
	if u.shouldTerminate() {
		return
	}
	ticker := time.NewTicker(time.Duration(u.interval.Load()))
	for u.shouldContinue() {
		u.updateFunc()
		<-ticker.C
	}
	ticker.Stop()
}

func (u *updater) setInterval(d time.Duration) {
	u.interval.Store(int64(d))
}

type notifier chan struct{}

func newNotifier() notifier { return make(notifier, 1) }

func (n notifier) signal() {
	select {
	case n <- struct{}{}:
	default:
	}
}

type segmentWriter interface {
	write(seg segment) error
}

// datagramWriter serializes one segment per datagram and retries a failed
// write like Xray's RetryableWriter (5 attempts, 100 ms apart).
type datagramWriter struct {
	access sync.Mutex
	buffer []byte
	writer io.Writer
}

func (w *datagramWriter) write(seg segment) error {
	w.access.Lock()
	defer w.access.Unlock()
	size := seg.byteSize()
	if cap(w.buffer) < size {
		w.buffer = make([]byte, size)
	}
	b := w.buffer[:size]
	seg.serialize(b)
	var err error
	for attempt := 0; attempt < 5; attempt++ {
		if _, err = w.writer.Write(b); err == nil {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return err
}

type connMetadata struct {
	localAddr    net.Addr
	remoteAddr   net.Addr
	conversation uint16
}

// connection is an mKCP session over a datagram writer; incoming datagrams are
// fed through input.
type connection struct {
	meta       connMetadata
	closer     io.Closer
	readDL     atomic.Int64
	writeDL    atomic.Int64
	since      int64
	dataInput  notifier
	dataOutput notifier
	config     *config

	state            atomic.Int32
	stateBeginTime   atomic.Uint32
	lastIncomingTime atomic.Uint32
	lastPingTime     atomic.Uint32

	mss       uint32
	roundTrip *roundTripInfo

	receivingWorker *receivingWorker
	sendingWorker   *sendingWorker

	output segmentWriter

	dataUpdater *updater
	pingUpdater *updater

	terminateOnce sync.Once
}

func newConnection(meta connMetadata, writer io.Writer, closer io.Closer, config *config) *connection {
	c := &connection{
		meta:       meta,
		closer:     closer,
		since:      nowMillisec(),
		dataInput:  newNotifier(),
		dataOutput: newNotifier(),
		config:     config,
		output:     &datagramWriter{writer: writer},
		mss:        config.mtu - dataSegmentOverhead,
		roundTrip: &roundTripInfo{
			rto:    100,
			minRtt: config.tti,
		},
	}
	c.receivingWorker = newReceivingWorker(c)
	c.sendingWorker = newSendingWorker(c)

	isTerminating := func() bool {
		return c.getState().is(stateTerminating, stateTerminated)
	}
	isTerminated := func() bool {
		return c.getState() == stateTerminated
	}
	c.dataUpdater = newUpdater(
		config.tti,
		func() bool {
			return !isTerminating() && (c.sendingWorker.updateNecessary() || c.receivingWorker.updateNecessary())
		},
		isTerminating,
		c.flush,
	)
	c.pingUpdater = newUpdater(
		5000,
		func() bool { return !isTerminated() },
		isTerminated,
		c.flush,
	)
	c.pingUpdater.wakeUp()
	return c
}

func (c *connection) elapsed() uint32 {
	return uint32(nowMillisec() - c.since)
}

func (c *connection) getState() state {
	return state(c.state.Load())
}

func waitNotifier(n notifier, deadline *atomic.Int64) error {
	for i := 0; i < 16; i++ {
		select {
		case <-n:
			return nil
		default:
			runtime.Gosched()
		}
	}
	duration := 16 * time.Second
	var dl time.Time
	if nanos := deadline.Load(); nanos != 0 {
		dl = time.Unix(0, nanos)
		duration = time.Until(dl)
		if duration < 0 {
			return os.ErrDeadlineExceeded
		}
	}
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-n:
	case <-timer.C:
		if !dl.IsZero() && dl.Before(time.Now()) {
			return os.ErrDeadlineExceeded
		}
	}
	return nil
}

func (c *connection) Read(b []byte) (int, error) {
	for {
		if c.getState().is(stateReadyToClose, stateTerminating, stateTerminated) {
			return 0, io.EOF
		}
		n := c.receivingWorker.read(b)
		if n > 0 {
			c.dataUpdater.wakeUp()
			return n, nil
		}
		if c.getState() == statePeerTerminating {
			return 0, io.EOF
		}
		if err := waitNotifier(c.dataInput, &c.readDL); err != nil {
			return 0, err
		}
	}
}

func (c *connection) Write(b []byte) (int, error) {
	total := len(b)
	updatePending := false
	defer func() {
		if updatePending {
			c.dataUpdater.wakeUp()
		}
	}()
	var chunk []byte
	for {
		for {
			if c.getState() != stateActive {
				return 0, io.ErrClosedPipe
			}
			if chunk == nil {
				if len(b) == 0 {
					return total, nil
				}
				n := min(int(c.mss), len(b))
				chunk = append([]byte(nil), b[:n]...)
				b = b[n:]
			}
			if !c.sendingWorker.push(chunk) {
				break
			}
			updatePending = true
			chunk = nil
		}
		if updatePending {
			c.dataUpdater.wakeUp()
			updatePending = false
		}
		if err := waitNotifier(c.dataOutput, &c.writeDL); err != nil {
			return 0, err
		}
	}
}

func (c *connection) setState(s state) {
	current := c.elapsed()
	c.state.Store(int32(s))
	c.stateBeginTime.Store(current)

	switch s {
	case stateReadyToClose:
		c.receivingWorker.closeRead()
	case statePeerClosed:
		c.sendingWorker.closeWrite()
	case stateTerminating:
		c.receivingWorker.closeRead()
		c.sendingWorker.closeWrite()
		c.pingUpdater.setInterval(time.Second)
	case statePeerTerminating:
		c.sendingWorker.closeWrite()
		c.pingUpdater.setInterval(time.Second)
	case stateTerminated:
		c.receivingWorker.closeRead()
		c.sendingWorker.closeWrite()
		c.pingUpdater.setInterval(time.Second)
		c.dataUpdater.wakeUp()
		c.pingUpdater.wakeUp()
		go c.terminate()
	}
}

func (c *connection) Close() error {
	c.dataInput.signal()
	c.dataOutput.signal()

	switch c.getState() {
	case stateReadyToClose, stateTerminating, stateTerminated:
		return errClosedConnection
	case stateActive:
		c.setState(stateReadyToClose)
	case statePeerClosed:
		c.setState(stateTerminating)
	case statePeerTerminating:
		c.setState(stateTerminated)
	}
	return nil
}

func (c *connection) LocalAddr() net.Addr  { return c.meta.localAddr }
func (c *connection) RemoteAddr() net.Addr { return c.meta.remoteAddr }

func (c *connection) SetDeadline(t time.Time) error {
	c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

func (c *connection) SetReadDeadline(t time.Time) error {
	c.readDL.Store(deadlineNanos(t))
	c.dataInput.signal()
	return nil
}

func (c *connection) SetWriteDeadline(t time.Time) error {
	c.writeDL.Store(deadlineNanos(t))
	c.dataOutput.signal()
	return nil
}

func deadlineNanos(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}

func (c *connection) terminate() {
	c.terminateOnce.Do(func() {
		c.dataInput.signal()
		c.dataOutput.signal()
		c.closer.Close()
		c.sendingWorker.release()
		c.receivingWorker.release()
	})
}

func (c *connection) handleOption(opt segmentOption) {
	if opt&segmentOptionClose == segmentOptionClose {
		c.onPeerClosed()
	}
}

func (c *connection) onPeerClosed() {
	switch c.getState() {
	case stateReadyToClose:
		c.setState(stateTerminating)
	case stateActive:
		c.setState(statePeerClosed)
	}
}

// input processes the segments of one received datagram.
func (c *connection) input(segments []segment) {
	current := c.elapsed()
	c.lastIncomingTime.Store(current)

	for _, seg := range segments {
		if seg.conversation() != c.meta.conversation {
			break
		}
		switch seg := seg.(type) {
		case *dataSegment:
			c.handleOption(seg.option)
			c.receivingWorker.processSegment(seg)
			if c.receivingWorker.isDataAvailable() {
				c.dataInput.signal()
			}
			c.dataUpdater.wakeUp()
		case *ackSegment:
			c.handleOption(seg.option)
			c.sendingWorker.processSegment(current, seg, c.roundTrip.timeout())
			c.dataOutput.signal()
			c.dataUpdater.wakeUp()
		case *cmdOnlySegment:
			c.handleOption(seg.option)
			if seg.command() == commandTerminate {
				switch c.getState() {
				case stateActive, statePeerClosed:
					c.setState(statePeerTerminating)
				case stateReadyToClose:
					c.setState(stateTerminating)
				case stateTerminating:
					c.setState(stateTerminated)
				}
			}
			if seg.option == segmentOptionClose || seg.command() == commandTerminate {
				c.dataInput.signal()
				c.dataOutput.signal()
			}
			c.sendingWorker.processReceivingNext(seg.receivingNext)
			c.receivingWorker.processSendingNext(seg.sendingNext)
			c.roundTrip.updatePeerRTO(seg.peerRTO, current)
		}
	}
}

func (c *connection) flush() {
	current := c.elapsed()

	if c.getState() == stateTerminated {
		return
	}
	if c.getState() == stateActive && current-c.lastIncomingTime.Load() >= 30000 {
		c.Close()
	}
	if c.getState() == stateReadyToClose && c.sendingWorker.isEmpty() {
		c.setState(stateTerminating)
	}

	if c.getState() == stateTerminating {
		c.ping(current, commandTerminate)
		if current-c.stateBeginTime.Load() > 8000 {
			c.setState(stateTerminated)
		}
		return
	}
	if c.getState() == statePeerTerminating && current-c.stateBeginTime.Load() > 4000 {
		c.setState(stateTerminating)
	}
	if c.getState() == stateReadyToClose && current-c.stateBeginTime.Load() > 15000 {
		c.setState(stateTerminating)
	}

	c.receivingWorker.flush(current)
	c.sendingWorker.flush(current)

	if current-c.lastPingTime.Load() >= 3000 {
		c.ping(current, commandPing)
	}
}

func (c *connection) ping(current uint32, cmd command) {
	seg := &cmdOnlySegment{
		conv:          c.meta.conversation,
		cmd:           cmd,
		receivingNext: c.receivingWorker.nextNumberValue(),
		sendingNext:   c.sendingWorker.firstUnacknowledgedValue(),
		peerRTO:       c.roundTrip.timeout(),
	}
	if c.getState() == stateReadyToClose {
		seg.option = segmentOptionClose
	}
	c.output.write(seg)
	c.lastPingTime.Store(current)
}
