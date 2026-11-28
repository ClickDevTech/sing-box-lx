package v2raymkcp

import (
	"container/list"
	"sync"
)

type sendingWindow struct {
	cache             *list.List
	totalInFlightSize uint32
	writer            segmentWriter
	onPacketLoss      func(uint32)
}

func newSendingWindow(writer segmentWriter, onPacketLoss func(uint32)) *sendingWindow {
	return &sendingWindow{
		cache:        list.New(),
		writer:       writer,
		onPacketLoss: onPacketLoss,
	}
}

func (sw *sendingWindow) release() {
	sw.cache.Init()
}

func (sw *sendingWindow) len() uint32 {
	return uint32(sw.cache.Len())
}

func (sw *sendingWindow) isEmpty() bool {
	return sw.cache.Len() == 0
}

func (sw *sendingWindow) push(number uint32, payload []byte) {
	sw.cache.PushBack(&dataSegment{number: number, payload: payload})
}

func (sw *sendingWindow) firstNumber() uint32 {
	return sw.cache.Front().Value.(*dataSegment).number
}

func (sw *sendingWindow) clear(una uint32) {
	for !sw.isEmpty() {
		seg := sw.cache.Front().Value.(*dataSegment)
		if seg.number >= una {
			break
		}
		sw.cache.Remove(sw.cache.Front())
	}
}

func (sw *sendingWindow) handleFastAck(number uint32, rto uint32) {
	if sw.isEmpty() {
		return
	}
	sw.visit(func(seg *dataSegment) bool {
		if number == seg.number || number-seg.number > 0x7FFFFFFF {
			return false
		}
		if seg.transmit > 0 && seg.timeout > rto/3 {
			seg.timeout -= rto / 3
		}
		return true
	})
}

func (sw *sendingWindow) visit(visitor func(seg *dataSegment) bool) {
	for e := sw.cache.Front(); e != nil; e = e.Next() {
		if !visitor(e.Value.(*dataSegment)) {
			break
		}
	}
}

func (sw *sendingWindow) flush(current uint32, rto uint32, maxInFlightSize uint32) {
	if sw.isEmpty() {
		return
	}

	var lost uint32
	var inFlightSize uint32

	sw.visit(func(seg *dataSegment) bool {
		if current-seg.timeout >= 0x7FFFFFFF {
			return true
		}
		if seg.transmit == 0 {
			sw.totalInFlightSize++
		} else {
			lost++
		}
		seg.timeout = current + rto

		seg.timestamp = current
		seg.transmit++
		sw.writer.write(seg)
		inFlightSize++
		return inFlightSize < maxInFlightSize
	})

	if sw.onPacketLoss != nil && inFlightSize > 0 && sw.totalInFlightSize != 0 {
		rate := lost * 100 / sw.totalInFlightSize
		sw.onPacketLoss(rate)
	}
}

func (sw *sendingWindow) remove(number uint32) bool {
	for e := sw.cache.Front(); e != nil; e = e.Next() {
		seg := e.Value.(*dataSegment)
		if seg.number > number {
			return false
		} else if seg.number == number {
			if sw.totalInFlightSize > 0 {
				sw.totalInFlightSize--
			}
			sw.cache.Remove(e)
			return true
		}
	}
	return false
}

type sendingWorker struct {
	sync.RWMutex
	conn                       *connection
	window                     *sendingWindow
	firstUnacknowledged        uint32
	nextNumber                 uint32
	remoteNextNumber           uint32
	controlWindow              uint32
	fastResend                 uint32
	windowSize                 uint32
	firstUnacknowledgedUpdated bool
	closed                     bool
}

func newSendingWorker(conn *connection) *sendingWorker {
	worker := &sendingWorker{
		conn:             conn,
		fastResend:       2,
		remoteNextNumber: 32,
		controlWindow:    conn.config.sendingInFlightSize(),
		windowSize:       conn.config.sendingBufferSize(),
	}
	worker.window = newSendingWindow(worker, worker.onPacketLoss)
	return worker
}

func (w *sendingWorker) release() {
	w.Lock()
	w.window.release()
	w.closed = true
	w.Unlock()
}

func (w *sendingWorker) processReceivingNext(nextNumber uint32) {
	w.Lock()
	defer w.Unlock()
	w.processReceivingNextWithoutLock(nextNumber)
}

func (w *sendingWorker) processReceivingNextWithoutLock(nextNumber uint32) {
	w.window.clear(nextNumber)
	w.findFirstUnacknowledged()
}

func (w *sendingWorker) findFirstUnacknowledged() {
	first := w.firstUnacknowledged
	if !w.window.isEmpty() {
		w.firstUnacknowledged = w.window.firstNumber()
	} else {
		w.firstUnacknowledged = w.nextNumber
	}
	if first != w.firstUnacknowledged {
		w.firstUnacknowledgedUpdated = true
	}
}

func (w *sendingWorker) processAck(number uint32) bool {
	// number < firstUnacknowledged || number >= nextNumber
	if number-w.firstUnacknowledged > 0x7FFFFFFF || number-w.nextNumber < 0x7FFFFFFF {
		return false
	}
	removed := w.window.remove(number)
	if removed {
		w.findFirstUnacknowledged()
	}
	return removed
}

func (w *sendingWorker) processSegment(current uint32, seg *ackSegment, rto uint32) {
	w.Lock()
	defer w.Unlock()

	if w.closed {
		return
	}
	if w.remoteNextNumber < seg.receivingWindow {
		w.remoteNextNumber = seg.receivingWindow
	}
	w.processReceivingNextWithoutLock(seg.receivingNext)

	if seg.isEmpty() {
		return
	}

	var maxack uint32
	var maxackRemoved bool
	for _, number := range seg.numbers {
		removed := w.processAck(number)
		if maxack < number {
			maxack = number
			maxackRemoved = removed
		}
	}

	if maxackRemoved {
		w.window.handleFastAck(maxack, rto)
		if current-seg.timestamp < 10000 {
			w.conn.roundTrip.update(current-seg.timestamp, current)
		}
	}
}

func (w *sendingWorker) push(payload []byte) bool {
	w.Lock()
	defer w.Unlock()

	if w.closed {
		return false
	}
	if w.window.len() > w.windowSize {
		return false
	}
	w.window.push(w.nextNumber, payload)
	w.nextNumber++
	return true
}

func (w *sendingWorker) write(seg segment) error {
	dataSeg := seg.(*dataSegment)
	dataSeg.conv = w.conn.meta.conversation
	dataSeg.sendingNext = w.firstUnacknowledged
	dataSeg.option = 0
	if w.conn.getState() == stateReadyToClose {
		dataSeg.option = segmentOptionClose
	}
	return w.conn.output.write(dataSeg)
}

func (w *sendingWorker) onPacketLoss(lossRate uint32) {
	if w.conn.roundTrip.timeout() == 0 {
		return
	}
	if lossRate >= 15 {
		w.controlWindow = 3 * w.controlWindow / 4
	}
	if lossRate <= 5 {
		w.controlWindow += w.controlWindow / 4
	}
	if w.controlWindow < 16 {
		w.controlWindow = 16
	}
	cwnd := w.conn.config.sendingInFlightSize()
	if w.controlWindow > cwnd {
		w.controlWindow = cwnd
	}
}

func (w *sendingWorker) flush(current uint32) {
	w.Lock()

	if w.closed {
		w.Unlock()
		return
	}

	cwnd := w.conn.config.sendingInFlightSize()
	if cwnd > w.remoteNextNumber-w.firstUnacknowledged {
		cwnd = w.remoteNextNumber - w.firstUnacknowledged
	}
	if cwnd > w.controlWindow {
		cwnd = w.controlWindow
	}
	cwnd *= w.conn.config.cwndMultiplier

	if !w.window.isEmpty() {
		w.window.flush(current, w.conn.roundTrip.timeout(), cwnd)
		w.firstUnacknowledgedUpdated = false
	}

	updated := w.firstUnacknowledgedUpdated
	w.firstUnacknowledgedUpdated = false

	w.Unlock()

	if updated {
		w.conn.ping(current, commandPing)
	}
}

func (w *sendingWorker) closeWrite() {
	w.Lock()
	defer w.Unlock()
	w.window.clear(0xFFFFFFFF)
}

func (w *sendingWorker) isEmpty() bool {
	w.RLock()
	defer w.RUnlock()
	return w.window.isEmpty()
}

func (w *sendingWorker) updateNecessary() bool {
	return !w.isEmpty()
}

func (w *sendingWorker) firstUnacknowledgedValue() uint32 {
	w.RLock()
	defer w.RUnlock()
	return w.firstUnacknowledged
}
