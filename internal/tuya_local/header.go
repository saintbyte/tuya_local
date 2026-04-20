package tuya_local

import "bytes"

var (
	PROTOCOL_VERSION_BYTES_31 = []byte("3.1")
	PROTOCOL_VERSION_BYTES_33 = []byte("3.3")
	PROTOCOL_VERSION_BYTES_34 = []byte("3.4")
	PROTOCOL_VERSION_BYTES_35 = []byte("3.5")
	PROTOCOL_3x_HEADER        = bytes.Repeat([]byte{0x00}, 12)
	PROTOCOL_33_HEADER        = append(PROTOCOL_VERSION_BYTES_33, PROTOCOL_3x_HEADER...)
	PROTOCOL_34_HEADER        = append(PROTOCOL_VERSION_BYTES_34, PROTOCOL_3x_HEADER...)
	PROTOCOL_35_HEADER        = append(PROTOCOL_VERSION_BYTES_35, PROTOCOL_3x_HEADER...)

	// Форматы сообщений (аналог struct.pack)
	MESSAGE_HEADER_FMT_55AA = ">4I"    // 4*uint32: prefix, seqno, cmd, length [, retcode]
	MESSAGE_HEADER_FMT_6699 = ">IHIII" // 4*uint32: prefix, unknown, seqno, cmd, length
	MESSAGE_RETCODE_FMT     = ">I"     // retcode for received messages
	MESSAGE_END_FMT_55AA    = ">2I"    // 2*uint32: crc, suffix
	MESSAGE_END_FMT_HMAC    = ">32sI"  // 32s:hmac, uint32:suffix
	MESSAGE_END_FMT_6699    = ">16sI"  // 16s:tag, suffix

	// Значения префиксов и суффиксов
	PREFIX_55AA_VALUE = uint32(0x000055AA)
	PREFIX_55AA_BIN   = []byte{0x00, 0x00, 0x55, 0xAA}
	SUFFIX_55AA_VALUE = uint32(0x0000AA55)
	SUFFIX_55AA_BIN   = []byte{0x00, 0x00, 0xAA, 0x55}
	PREFIX_6699_VALUE = uint32(0x00006699)
	PREFIX_6699_BIN   = []byte{0x00, 0x00, 0x66, 0x99}
	SUFFIX_6699_VALUE = uint32(0x00009966)
	SUFFIX_6699_BIN   = []byte{0x00, 0x00, 0x99, 0x66}
)
