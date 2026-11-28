package v2raymkcp

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func serializeSegment(seg segment) []byte {
	b := make([]byte, seg.byteSize())
	seg.serialize(b)
	return b
}

// Layouts follow Xray-core transport/internet/kcp/segment.go.
func TestSegmentWireLayout(t *testing.T) {
	data := &dataSegment{conv: 0x0102, option: segmentOptionClose, timestamp: 0x03040506, number: 0x0708090a, sendingNext: 0x0b0c0d0e, payload: []byte("hi")}
	if got, want := hex.EncodeToString(serializeSegment(data)), "01020101"+"03040506"+"0708090a"+"0b0c0d0e"+"0002"+"6869"; got != want {
		t.Fatalf("data segment\n got %s\nwant %s", got, want)
	}

	ack := &ackSegment{conv: 0x0102, receivingWindow: 0x11, receivingNext: 0x22, timestamp: 0x33, numbers: []uint32{5, 6}}
	if got, want := hex.EncodeToString(serializeSegment(ack)), "01020000"+"00000011"+"00000022"+"00000033"+"02"+"00000005"+"00000006"; got != want {
		t.Fatalf("ack segment\n got %s\nwant %s", got, want)
	}

	cmd := &cmdOnlySegment{conv: 0x0102, cmd: commandTerminate, sendingNext: 1, receivingNext: 2, peerRTO: 3}
	if got, want := hex.EncodeToString(serializeSegment(cmd)), "01020200"+"00000001"+"00000002"+"00000003"; got != want {
		t.Fatalf("cmd segment\n got %s\nwant %s", got, want)
	}
}

func TestReadSegmentsConcatenated(t *testing.T) {
	var datagram []byte
	datagram = append(datagram, serializeSegment(&dataSegment{conv: 7, number: 1, payload: []byte("abc")})...)
	datagram = append(datagram, serializeSegment(&ackSegment{conv: 7, numbers: []uint32{9}})...)
	datagram = append(datagram, serializeSegment(&cmdOnlySegment{conv: 7, cmd: commandPing, peerRTO: 100})...)

	segments := readSegments(datagram)
	if len(segments) != 3 {
		t.Fatalf("got %d segments", len(segments))
	}
	if seg, ok := segments[0].(*dataSegment); !ok || seg.number != 1 || !bytes.Equal(seg.payload, []byte("abc")) {
		t.Fatalf("bad data segment %+v", segments[0])
	}
	if seg, ok := segments[1].(*ackSegment); !ok || len(seg.numbers) != 1 || seg.numbers[0] != 9 {
		t.Fatalf("bad ack segment %+v", segments[1])
	}
	if seg, ok := segments[2].(*cmdOnlySegment); !ok || seg.cmd != commandPing || seg.peerRTO != 100 {
		t.Fatalf("bad cmd segment %+v", segments[2])
	}
}

func TestReadSegmentRejectsTruncated(t *testing.T) {
	full := serializeSegment(&dataSegment{conv: 1, payload: []byte("payload")})
	for n := 0; n < len(full); n++ {
		if seg, _ := readSegment(full[:n]); seg != nil {
			t.Fatalf("accepted truncated segment of %d bytes", n)
		}
	}
	// Xray rejects a data segment with no payload byte (len < 15 after the header).
	if seg, _ := readSegment(serializeSegment(&dataSegment{conv: 1})); seg != nil {
		t.Fatal("accepted empty data segment")
	}
}
