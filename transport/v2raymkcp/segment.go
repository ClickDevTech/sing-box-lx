package v2raymkcp

import "encoding/binary"

// Wire format (Xray-core transport/internet/kcp/segment.go). Every segment
// starts with conv(2) cmd(1) opt(1); all integers are big-endian. One datagram
// may carry several segments back to back.

type command byte

const (
	commandACK       command = 0
	commandData      command = 1
	commandTerminate command = 2
	commandPing      command = 3
)

type segmentOption byte

const segmentOptionClose segmentOption = 1

const (
	dataSegmentOverhead = 18
	ackNumberLimit      = 128
)

type segment interface {
	conversation() uint16
	command() command
	byteSize() int
	serialize([]byte)
}

type dataSegment struct {
	conv        uint16
	option      segmentOption
	timestamp   uint32
	number      uint32
	sendingNext uint32
	payload     []byte

	timeout  uint32
	transmit uint32
}

func (s *dataSegment) conversation() uint16 { return s.conv }
func (*dataSegment) command() command       { return commandData }
func (s *dataSegment) byteSize() int        { return dataSegmentOverhead + len(s.payload) }

func (s *dataSegment) serialize(b []byte) {
	binary.BigEndian.PutUint16(b, s.conv)
	b[2] = byte(commandData)
	b[3] = byte(s.option)
	binary.BigEndian.PutUint32(b[4:], s.timestamp)
	binary.BigEndian.PutUint32(b[8:], s.number)
	binary.BigEndian.PutUint32(b[12:], s.sendingNext)
	binary.BigEndian.PutUint16(b[16:], uint16(len(s.payload)))
	copy(b[18:], s.payload)
}

func (s *dataSegment) parse(b []byte) (bool, []byte) {
	if len(b) < 15 {
		return false, nil
	}
	s.timestamp = binary.BigEndian.Uint32(b)
	s.number = binary.BigEndian.Uint32(b[4:])
	s.sendingNext = binary.BigEndian.Uint32(b[8:])
	dataLen := int(binary.BigEndian.Uint16(b[12:]))
	b = b[14:]
	if len(b) < dataLen {
		return false, nil
	}
	s.payload = append([]byte(nil), b[:dataLen]...)
	return true, b[dataLen:]
}

type ackSegment struct {
	conv            uint16
	option          segmentOption
	receivingWindow uint32
	receivingNext   uint32
	timestamp       uint32
	numbers         []uint32

	limit int
}

func newAckSegment(limit int) *ackSegment {
	if limit <= 0 {
		limit = 1
	}
	if limit > ackNumberLimit {
		limit = ackNumberLimit
	}
	return &ackSegment{limit: limit}
}

func (s *ackSegment) conversation() uint16 { return s.conv }
func (*ackSegment) command() command       { return commandACK }
func (s *ackSegment) byteSize() int        { return 17 + len(s.numbers)*4 }
func (s *ackSegment) isFull() bool         { return len(s.numbers) == s.limit }
func (s *ackSegment) isEmpty() bool        { return len(s.numbers) == 0 }

func (s *ackSegment) putTimestamp(timestamp uint32) {
	if timestamp-s.timestamp < 0x7FFFFFFF {
		s.timestamp = timestamp
	}
}

func (s *ackSegment) putNumber(number uint32) {
	s.numbers = append(s.numbers, number)
}

func (s *ackSegment) serialize(b []byte) {
	binary.BigEndian.PutUint16(b, s.conv)
	b[2] = byte(commandACK)
	b[3] = byte(s.option)
	binary.BigEndian.PutUint32(b[4:], s.receivingWindow)
	binary.BigEndian.PutUint32(b[8:], s.receivingNext)
	binary.BigEndian.PutUint32(b[12:], s.timestamp)
	b[16] = byte(len(s.numbers))
	n := 17
	for _, number := range s.numbers {
		binary.BigEndian.PutUint32(b[n:], number)
		n += 4
	}
}

func (s *ackSegment) parse(b []byte) (bool, []byte) {
	if len(b) < 13 {
		return false, nil
	}
	s.receivingWindow = binary.BigEndian.Uint32(b)
	s.receivingNext = binary.BigEndian.Uint32(b[4:])
	s.timestamp = binary.BigEndian.Uint32(b[8:])
	count := int(b[12])
	b = b[13:]
	if len(b) < count*4 {
		return false, nil
	}
	for i := 0; i < count; i++ {
		s.putNumber(binary.BigEndian.Uint32(b))
		b = b[4:]
	}
	return true, b
}

type cmdOnlySegment struct {
	conv          uint16
	cmd           command
	option        segmentOption
	sendingNext   uint32
	receivingNext uint32
	peerRTO       uint32
}

func (s *cmdOnlySegment) conversation() uint16 { return s.conv }
func (s *cmdOnlySegment) command() command     { return s.cmd }
func (*cmdOnlySegment) byteSize() int          { return 16 }

func (s *cmdOnlySegment) serialize(b []byte) {
	binary.BigEndian.PutUint16(b, s.conv)
	b[2] = byte(s.cmd)
	b[3] = byte(s.option)
	binary.BigEndian.PutUint32(b[4:], s.sendingNext)
	binary.BigEndian.PutUint32(b[8:], s.receivingNext)
	binary.BigEndian.PutUint32(b[12:], s.peerRTO)
}

func (s *cmdOnlySegment) parse(b []byte) (bool, []byte) {
	if len(b) < 12 {
		return false, nil
	}
	s.sendingNext = binary.BigEndian.Uint32(b)
	s.receivingNext = binary.BigEndian.Uint32(b[4:])
	s.peerRTO = binary.BigEndian.Uint32(b[8:])
	return true, b[12:]
}

// readSegment parses one segment off the front of b and returns the rest.
func readSegment(b []byte) (segment, []byte) {
	if len(b) < 4 {
		return nil, nil
	}
	conv := binary.BigEndian.Uint16(b)
	cmd := command(b[2])
	opt := segmentOption(b[3])
	b = b[4:]

	var (
		seg   segment
		valid bool
	)
	switch cmd {
	case commandData:
		s := &dataSegment{conv: conv, option: opt}
		valid, b = s.parse(b)
		seg = s
	case commandACK:
		s := &ackSegment{conv: conv, option: opt, limit: ackNumberLimit}
		valid, b = s.parse(b)
		seg = s
	default:
		s := &cmdOnlySegment{conv: conv, cmd: cmd, option: opt}
		valid, b = s.parse(b)
		seg = s
	}
	if !valid {
		return nil, nil
	}
	return seg, b
}

func readSegments(b []byte) []segment {
	var result []segment
	for len(b) > 0 {
		seg, rest := readSegment(b)
		if seg == nil {
			break
		}
		result = append(result, seg)
		b = rest
	}
	return result
}
