package tuya_local

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"time"
)

// AESCipher — структура для шифрования/дешифрования с поддержкой ECB/GCM/CTR.
type AESCipher struct {
	Key     []byte
	HasGCM  bool
	LibName string
	LibVer  string
}

// NewAESCipher — конструктор для AESCipher.
func NewAESCipher(key []byte) *AESCipher {
	return &AESCipher{
		Key:     key,
		HasGCM:  true, // Go поддерживает GCM из коробки
		LibName: "crypto/aes",
		LibVer:  "go1.21+",
	}
}

// Pad — добавление PKCS#7 padding.
func (a *AESCipher) Pad(data []byte, blockSize int) []byte {
	padLen := blockSize - len(data)%blockSize
	padText := bytes.Repeat([]byte{byte(padLen)}, padLen)
	return append(data, padText...)
}

// Unpad — удаление PKCS#7 padding.
func (a *AESCipher) Unpad(data []byte, verify bool) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("empty data")
	}
	padLen := int(data[len(data)-1])
	if padLen < 1 || padLen > 16 {
		return nil, errors.New("invalid padding length")
	}
	if verify {
		for i := 0; i < padLen; i++ {
			if data[len(data)-1-i] != byte(padLen) {
				return nil, errors.New("invalid padding data")
			}
		}
	}
	return data[:len(data)-padLen], nil
}

// GetEncryptionIV — генерация IV для шифрования (если iv=true).
func (a *AESCipher) GetEncryptionIV(iv interface{}) []byte {
	if !a.HasGCM {
		panic("GCM not supported")
	}

	switch v := iv.(type) {
	case bool:
		if v {
			return []byte(fmt.Sprintf("%d", time.Now().UnixNano()/1e6)[:12]) // IV на основе времени
		}
		return nil
	case []byte:
		return v
	default:
		return nil
	}
}

// GetDecryptionIV — извлечение IV из данных (если iv=true).
func (a *AESCipher) GetDecryptionIV(iv interface{}, data []byte) ([]byte, []byte) {
	if !a.HasGCM {
		panic("GCM not supported")
	}

	switch v := iv.(type) {
	case bool:
		if v {
			return data[:12], data[12:] // GCM использует 12-байтный nonce
		}
		return nil, data
	case []byte:
		return v, data
	default:
		return nil, data
	}
}

// ECB mode implementation
type ecb struct {
	b         cipher.Block
	blockSize int
}

func newECB(b cipher.Block) *ecb {
	return &ecb{
		b:         b,
		blockSize: b.BlockSize(),
	}
}

func (x *ecb) BlockSize() int { return x.blockSize }

func (x *ecb) CryptBlocks(dst, src []byte, encrypt bool) {
	if len(src)%x.blockSize != 0 {
		panic("crypto/cipher: input not full blocks")
	}
	if len(dst) < len(src) {
		panic("crypto/cipher: output smaller than input")
	}
	for i := 0; i < len(src); i += x.blockSize {
		if encrypt {
			x.b.Encrypt(dst[i:i+x.blockSize], src[i:i+x.blockSize])
		} else {
			x.b.Decrypt(dst[i:i+x.blockSize], src[i:i+x.blockSize])
		}
	}
}

type ecbEncrypter struct{ *ecb }
type ecbDecrypter struct{ *ecb }

func NewECBEncrypter(b cipher.Block) *ecbEncrypter {
	return &ecbEncrypter{newECB(b)}
}

func NewECBDecrypter(b cipher.Block) *ecbDecrypter {
	return &ecbDecrypter{newECB(b)}
}

func (x *ecbEncrypter) CryptBlocks(dst, src []byte) {
	x.ecb.CryptBlocks(dst, src, true)
}

func (x *ecbDecrypter) CryptBlocks(dst, src []byte) {
	x.ecb.CryptBlocks(dst, src, false)
}

// Encrypt — шифрование данных (ECB или GCM).
func (a *AESCipher) Encrypt(raw []byte, useBase64, pad bool, iv interface{}, header []byte) ([]byte, error) {
	block, err := aes.NewCipher(a.Key)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %v", err)
	}

	var result []byte

	// Проверяем, нужно ли использовать IV (GCM)
	if ivBool, ok := iv.(bool); ok && ivBool {
		ivBytes := a.GetEncryptionIV(iv)
		if ivBytes == nil {
			ivBytes = make([]byte, 12) // GCM рекомендует 12 байт
			if _, err := rand.Read(ivBytes); err != nil {
				return nil, fmt.Errorf("failed to generate IV: %v", err)
			}
		}

		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil, fmt.Errorf("failed to create GCM: %v", err)
		}

		// Для GCM padding не нужен
		result = gcm.Seal(nil, ivBytes, raw, header)
		result = append(ivBytes, result...) // Добавляем nonce в начало
	} else {
		// ECB mode
		if pad {
			raw = a.Pad(raw, aes.BlockSize)
		}
		encrypter := NewECBEncrypter(block)
		result = make([]byte, len(raw))
		encrypter.CryptBlocks(result, raw)
	}

	if useBase64 {
		return []byte(base64.StdEncoding.EncodeToString(result)), nil
	}
	return result, nil
}

// Decrypt — дешифрование данных (ECB или GCM).
func (a *AESCipher) Decrypt(enc []byte, useBase64, decodeText, verifyPadding bool, iv interface{}, header, tag []byte) ([]byte, error) {
	var data []byte
	var err error

	if useBase64 {
		data, err = base64.StdEncoding.DecodeString(string(enc))
		if err != nil {
			return nil, fmt.Errorf("base64 decode failed: %v", err)
		}
	} else {
		data = enc
	}

	block, err := aes.NewCipher(a.Key)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %v", err)
	}

	var result []byte

	// Проверяем, нужно ли использовать IV (GCM)
	if ivBool, ok := iv.(bool); ok && ivBool {
		ivBytes, data := a.GetDecryptionIV(iv, data)

		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil, fmt.Errorf("failed to create GCM: %v", err)
		}

		// Если тег не передан, берем его из конца данных
		if len(tag) == 0 && len(data) >= gcm.Overhead() {
			tag = data[len(data)-gcm.Overhead():]
			data = data[:len(data)-gcm.Overhead()]
		}

		result, err = gcm.Open(nil, ivBytes, data, header)
		if err != nil {
			return nil, fmt.Errorf("GCM decryption failed: %v", err)
		}
	} else {
		// ECB mode
		decrypter := NewECBDecrypter(block)
		result = make([]byte, len(data))
		decrypter.CryptBlocks(result, data)

		if verifyPadding {
			result, err = a.Unpad(result, true)
		} else {
			result, err = a.Unpad(result, false)
		}
		if err != nil {
			return nil, fmt.Errorf("unpadding failed: %v", err)
		}
	}

	if decodeText {
		// В Go возвращаем []byte, декодирование в строку — на стороне вызывающего
		return result, nil
	}
	return result, nil
}

/*
Example of usage
func main() {
	key := []byte("0123456789abcdef") // 16 байт для AES-128
	cipher := NewAESCipher(key)

	// Пример шифрования в ECB режиме
	plaintext := []byte("Hello, Tuya!")
	encrypted, err := cipher.Encrypt(plaintext, true, true, false, nil)
	if err != nil {
		panic(err)
	}
	fmt.Printf("Encrypted (ECB, base64): %s\n", encrypted)

	// Пример дешифрования
	decrypted, err := cipher.Decrypt(encrypted, true, true, true, false, nil, nil)
	if err != nil {
		panic(err)
	}
	fmt.Printf("Decrypted: %s\n", decrypted)

	// Пример шифрования в GCM режиме
	encryptedGCM, err := cipher.Encrypt(plaintext, true, false, true, []byte("header"))
	if err != nil {
		panic(err)
	}
	fmt.Printf("Encrypted (GCM, base64): %s\n", encryptedGCM)

	// Дешифрование GCM
	decryptedGCM, err := cipher.Decrypt(encryptedGCM, true, true, false, true, []byte("header"), nil)
	if err != nil {
		panic(err)
	}
	fmt.Printf("Decrypted (GCM): %s\n", decryptedGCM)
}

*/
