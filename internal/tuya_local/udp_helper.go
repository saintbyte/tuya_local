package tuya_local

import "crypto/md5"

func GetUDPKey() [16]byte {
	// Вычисляем MD5-хеш от строки "yGAdlopoPVldABfn"
	udpkey := md5.Sum([]byte("yGAdlopoPVldABfn"))
	return udpkey
}
