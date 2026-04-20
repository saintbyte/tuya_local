package tuya_local

// TuyaMessage — структура, эквивалентная namedtuple из Python.
// Дефолтные значения:
//   - CrcGood: true
//   - Prefix: 0x55AA
//   - IV: nil
type TuyaMessage struct {
	SeqNo   uint32 // Порядковый номер
	Cmd     uint32 // Команда
	RetCode uint16 // Код возврата
	Payload []byte // Полезная нагрузка
	Crc     uint16 // Контрольная сумма
	CrcGood bool   // Флаг корректности CRC (по умолчанию: true)
	Prefix  uint32 // Префикс (по умолчанию: 0x55AA)
	IV      []byte // Вектор инициализации (по умолчанию: nil)
}

// NewTuyaMessage — конструктор для создания экземпляра TuyaMessage с дефолтными значениями.
func NewTuyaMessage(seqno, cmd uint32, retcode uint16, payload []byte, crc uint16) *TuyaMessage {
	return &TuyaMessage{
		SeqNo:   seqno,
		Cmd:     cmd,
		RetCode: retcode,
		Payload: payload,
		Crc:     crc,
		CrcGood: true,
		Prefix:  0x55AA,
		IV:      nil,
	}
}
