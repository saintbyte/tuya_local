package tuya_local

type TuyaHeader struct {
	Prefix      uint32
	Seqno       uint32
	Cmd         uint32
	Length      uint32
	TotalLength uint32 // или uint16, если в вашем протоколе используется 2 байта
}

func NewTuyaHeader(prefix, seqno, cmd, length, totalLength uint32) *TuyaHeader {
	return &TuyaHeader{
		Prefix:      prefix,
		Seqno:       seqno,
		Cmd:         cmd,
		Length:      length,
		TotalLength: totalLength,
	}
}
