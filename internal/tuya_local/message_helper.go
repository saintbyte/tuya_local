package tuya_local

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

func HasSuffix(payload []byte) bool {
	if len(payload) < 4 {
		return false
	}
	return bytes.Equal(payload[len(payload)-4:], SUFFIX_55AA_BIN)
}

var (
	ErrDecodeError = errors.New("decode error")
)

func ParseHeader(data []byte) (*TuyaHeader, error) {
	var fmtStr string
	if bytes.Equal(data[:4], PREFIX_6699_BIN) {
		fmtStr = MESSAGE_HEADER_FMT_6699 // ">IHIII"
	} else {
		fmtStr = MESSAGE_HEADER_FMT_55AA // ">4I"
	}

	var headerLen int
	switch fmtStr {
	case ">4I":
		headerLen = 16 // 4 * 4 bytes
	case ">IHIII":
		headerLen = 14 // 4 + 2 + 4 + 4 + 4 bytes
	default:
		return nil, fmt.Errorf("%w: unknown format", ErrDecodeError)
	}

	if len(data) < headerLen {
		return nil, fmt.Errorf("%w: not enough data to unpack header", ErrDecodeError)
	}

	var prefix, seqno, cmd, payloadLen, totalLength uint32

	switch fmtStr {
	case ">4I":
		prefix = binary.BigEndian.Uint32(data[0:4])
		seqno = binary.BigEndian.Uint32(data[4:8])
		cmd = binary.BigEndian.Uint32(data[8:12])
		payloadLen = binary.BigEndian.Uint32(data[12:16])
		totalLength = payloadLen + uint32(headerLen)
	case ">IHIII":
		prefix = binary.BigEndian.Uint32(data[0:4])
		_ = binary.BigEndian.Uint16(data[4:6])
		seqno = binary.BigEndian.Uint32(data[6:10])
		cmd = binary.BigEndian.Uint32(data[10:14])
		payloadLen = binary.BigEndian.Uint32(data[14:18])
		totalLength = payloadLen + uint32(headerLen) + uint32(len(SUFFIX_6699_BIN))
	}

	if prefix != PREFIX_55AA_VALUE && prefix != PREFIX_6699_VALUE {
		return nil, fmt.Errorf("%w: header prefix wrong! %08X is not %08X or %08X", ErrDecodeError, prefix, PREFIX_55AA_VALUE, PREFIX_6699_VALUE)
	}

	if payloadLen > 1000 {
		return nil, fmt.Errorf("%w: header claims the packet size is over 1000 bytes! it is most likely corrupt. claimed size: %d bytes", ErrDecodeError, payloadLen)
	}

	return &TuyaHeader{
		Prefix:      prefix,
		Seqno:       seqno,
		Cmd:         cmd,
		Length:      payloadLen,
		TotalLength: totalLength,
	}, nil
}
