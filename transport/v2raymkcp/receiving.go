package v2raymkcp

import "sync"

type ackList struct {
	writer     segmentWriter
	timestamps []uint32
	numbers    []uint32
	nextFlush  []uint32

	flushCandidates []uint32
	dirty           bool

	mss uint32
}

func newAckList(writer segmentWriter, mss uint32) *ackList {
	return &ackList{
		writer:          writer,
		timestamps:      make([]uint32, 0, 128),
		numbers:         make([]uint32, 0, 128),
		nextFlush:       make([]uint32, 0, 128),
		flushCandidates: make([]uint32, 0, 128),
		mss:             mss,
	}
}

func (l *ackList) add(number uint32, timestamp uint32) {
	l.timestamps = append(l.timestamps, timestamp)
	l.numbers = append(l.numbers, number)
	l.nextFlush = append(l.nextFlush, 0)
	l.dirty = true
}

func (l *ackList) clear(una uint32) {
	count := 0
	for i := 0; i < len(l.numbers); i++ {
		if l.numbers[i] < una {
			continue
		}
		if i != count {
			l.numbers[count] = l.numbers[i]
			l.timestamps[count] = l.timestamps[i]
			l.nextFlush[count] = l.nextFlush[i]
		}
		count++
	}
	if count < len(l.numbers) {
		l.numbers = l.numbers[:count]
		l.timestamps = l.timestamps[:count]
		l.nextFlush = l.nextFlush[:count]
		l.dirty = true
	}
}

func (l *ackList) flush(current uint32, rto uint32) {
	l.flushCandidates = l.flushCandidates[:0]

	seg := newAckSegment((int(l.mss) - 17) / 4)
	for i := 0; i < len(l.numbers); i++ {
		if l.nextFlush[i] > current {
			if len(l.flushCandidates) < cap(l.flushCandidates) {
				l.flushCandidates = append(l.flushCandidates, l.numbers[i])
			}
			continue
		}
		seg.putNumber(l.numbers[i])
		seg.putTimestamp(l.timestamps[i])
		timeout := rto / 2
		if timeout < 20 {
			timeout = 20
		}
		l.nextFlush[i] = current + timeout

		if seg.isFull() {
			l.writer.write(seg)
			seg = newAckSegment((int(l.mss) - 17) / 4)
			l.dirty = false
		}
	}

	if l.dirty || !seg.isEmpty() {
		for _, number := range l.flushCandidates {
			if seg.isFull() {
				break
			}
			seg.putNumber(number)
		}
		l.writer.write(seg)
		l.dirty = false
	}
}

type receivingWorker struct {
	sync.RWMutex
	conn       *connection
	leftOver   [][]byte
	window     map[uint32]*dataSegment
	acklist    *ackList
	nextNumber uint32
	windowSize uint32
}

func newReceivingWorker(conn *connection) *receivingWorker {
	worker := &receivingWorker{
		conn:       conn,
		window:     make(map[uint32]*dataSegment),
		windowSize: conn.config.receivingInFlightSize(),
	}
	worker.acklist = newAckList(worker, conn.mss+dataSegmentOverhead)
	return worker
}

func (w *receivingWorker) release() {
	w.Lock()
	w.leftOver = nil
	w.Unlock()
}

func (w *receivingWorker) processSendingNext(number uint32) {
	w.Lock()
	defer w.Unlock()
	w.acklist.clear(number)
}

func (w *receivingWorker) processSegment(seg *dataSegment) {
	w.Lock()
	defer w.Unlock()

	number := seg.number
	idx := number - w.nextNumber
	if idx >= w.windowSize {
		return
	}
	w.acklist.clear(seg.sendingNext)
	w.acklist.add(number, seg.timestamp)

	if _, loaded := w.window[number]; !loaded {
		w.window[number] = seg
	}
}

func (w *receivingWorker) read(b []byte) int {
	w.Lock()
	defer w.Unlock()

	pending := w.leftOver
	w.leftOver = nil
	for {
		seg, loaded := w.window[w.nextNumber]
		if !loaded {
			break
		}
		delete(w.window, w.nextNumber)
		w.nextNumber++
		pending = append(pending, seg.payload)
	}

	n := 0
	for len(pending) > 0 && n < len(b) {
		copied := copy(b[n:], pending[0])
		n += copied
		if copied < len(pending[0]) {
			pending[0] = pending[0][copied:]
		} else {
			pending = pending[1:]
		}
	}
	if len(pending) > 0 {
		w.leftOver = pending
	}
	return n
}

func (w *receivingWorker) isDataAvailable() bool {
	w.RLock()
	defer w.RUnlock()
	_, loaded := w.window[w.nextNumber]
	return loaded
}

func (w *receivingWorker) nextNumberValue() uint32 {
	w.RLock()
	defer w.RUnlock()
	return w.nextNumber
}

func (w *receivingWorker) flush(current uint32) {
	w.Lock()
	defer w.Unlock()
	w.acklist.flush(current, w.conn.roundTrip.timeout())
}

func (w *receivingWorker) write(seg segment) error {
	ackSeg := seg.(*ackSegment)
	ackSeg.conv = w.conn.meta.conversation
	ackSeg.receivingNext = w.nextNumber
	ackSeg.receivingWindow = w.nextNumber + w.windowSize
	ackSeg.option = 0
	if w.conn.getState() == stateReadyToClose {
		ackSeg.option = segmentOptionClose
	}
	return w.conn.output.write(ackSeg)
}

func (*receivingWorker) closeRead() {}

func (w *receivingWorker) updateNecessary() bool {
	w.RLock()
	defer w.RUnlock()
	return len(w.acklist.numbers) > 0
}
