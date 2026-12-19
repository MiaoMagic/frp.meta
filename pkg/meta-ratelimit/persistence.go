package metaratelimit

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"time"
)

// ban.dat is a simple, versioned, binary format. It is deliberately not Gob and
// is not intended to be human-readable. All integers are big-endian.
//
// Layout:
//
//	magic       [8]byte  = "FRPBAN01"
//	version     uint16   = 1
//	recordCount uint32
//	payloadLen  uint32
//	payload     [payloadLen]byte   (concatenated records)
//	checksum    [32]byte  SHA-256(magic..payload)
//	hmac        [32]byte  HMAC-SHA256(key, magic..checksum)
const (
	banMagic             = "FRPBAN01"
	banVersion    uint16 = 1
	banHeaderLen         = 8 + 2 + 4 + 4 // 18 bytes
	banTrailerLen        = 32 + 32       // checksum + hmac
	// banMaxRecords bounds the number of persisted records.
	banMaxRecords = 100000
	// banMaxFileSize bounds the total ban.dat file size (16 MiB).
	banMaxFileSize int64 = 16 << 20
	// banMaxSourceLen bounds a source identifier (IPv6 string is 45 bytes).
	banMaxSourceLen = 256
	// banMaxReasonLen bounds the reason code.
	banMaxReasonLen = 16
)

var (
	errBadMagic           = errors.New("metaratelimit: invalid ban file magic")
	errUnsupportedVersion = errors.New("metaratelimit: unsupported ban file version")
	errChecksumMismatch   = errors.New("metaratelimit: ban file checksum mismatch")
	errHMACMismatch       = errors.New("metaratelimit: ban file HMAC mismatch")
	errTruncatedFile      = errors.New("metaratelimit: truncated ban file")
	errOversizedFile      = errors.New("metaratelimit: ban file exceeds size limit")
	errTooManyRecords     = errors.New("metaratelimit: ban file has too many records")
	errDuplicateRecord    = errors.New("metaratelimit: duplicate ban record")
	errInvalidRecord      = errors.New("metaratelimit: invalid ban record")
	errInvalidTime        = errors.New("metaratelimit: invalid ban timestamp")
)

// encodeRecord serializes a single ban. All integers are big-endian.
//
//	recordType uint8
//	reasonLen  uint8
//	reason     [reasonLen]byte
//	sourceLen  uint16
//	source     [sourceLen]byte
//	createdAt  int64 (unix seconds)
//	expiresAt  int64 (unix seconds)
func encodeRecord(b Ban) ([]byte, error) {
	if len(b.Reason) == 0 || len(b.Reason) > banMaxReasonLen {
		return nil, fmt.Errorf("%w: reason length", errInvalidRecord)
	}
	if len(b.Source) == 0 || len(b.Source) > banMaxSourceLen {
		return nil, fmt.Errorf("%w: source length", errInvalidRecord)
	}
	if b.RecordType != RecordFailClosedBan {
		return nil, fmt.Errorf("%w: unknown record type %d", errInvalidRecord, b.RecordType)
	}
	if err := validateBanTime(b.CreatedAt, b.ExpiresAt); err != nil {
		return nil, err
	}

	size := 1 + 1 + len(b.Reason) + 2 + len(b.Source) + 8 + 8
	buf := make([]byte, 0, size)
	buf = append(buf, byte(b.RecordType))
	buf = append(buf, byte(len(b.Reason)))
	buf = append(buf, b.Reason...)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(b.Source)))
	buf = append(buf, b.Source...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(b.CreatedAt.Unix()))
	buf = binary.BigEndian.AppendUint64(buf, uint64(b.ExpiresAt.Unix()))
	return buf, nil
}

// decodeRecord parses a single record from data, returning the ban and the
// number of bytes consumed.
func decodeRecord(data []byte) (Ban, int, error) {
	if len(data) < 1+1 {
		return Ban{}, 0, errTruncatedFile
	}
	b := Ban{RecordType: RecordType(data[0])}
	if b.RecordType != RecordFailClosedBan {
		return Ban{}, 0, fmt.Errorf("%w: unknown record type %d", errInvalidRecord, b.RecordType)
	}
	off := 1
	reasonLen := int(data[off])
	off++
	if reasonLen == 0 || reasonLen > banMaxReasonLen || off+reasonLen > len(data) {
		return Ban{}, 0, errInvalidRecord
	}
	b.Reason = string(data[off : off+reasonLen])
	off += reasonLen

	if off+2 > len(data) {
		return Ban{}, 0, errTruncatedFile
	}
	sourceLen := int(binary.BigEndian.Uint16(data[off:]))
	off += 2
	if sourceLen == 0 || sourceLen > banMaxSourceLen || off+sourceLen > len(data) {
		return Ban{}, 0, errInvalidRecord
	}
	b.Source = string(data[off : off+sourceLen])
	off += sourceLen

	if off+16 > len(data) {
		return Ban{}, 0, errTruncatedFile
	}
	b.CreatedAt = time.Unix(int64(binary.BigEndian.Uint64(data[off:])), 0)
	off += 8
	b.ExpiresAt = time.Unix(int64(binary.BigEndian.Uint64(data[off:])), 0)
	off += 8

	if err := validateBanTime(b.CreatedAt, b.ExpiresAt); err != nil {
		return Ban{}, 0, err
	}
	return b, off, nil
}

func validateBanTime(createdAt, expiresAt time.Time) error {
	if createdAt.IsZero() || expiresAt.IsZero() {
		return errInvalidTime
	}
	if !expiresAt.After(createdAt) {
		return errInvalidTime
	}
	return nil
}

// encodeBans serializes bans to the versioned, checksummed, HMAC'd file format.
// Records are sorted by (reason, source) for deterministic output.
func encodeBans(bans []Ban, key []byte) ([]byte, error) {
	sorted := append([]Ban(nil), bans...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Reason != sorted[j].Reason {
			return sorted[i].Reason < sorted[j].Reason
		}
		return sorted[i].Source < sorted[j].Source
	})

	var payload bytes.Buffer
	for i, b := range sorted {
		if i > 0 && sorted[i-1].Reason == b.Reason && sorted[i-1].Source == b.Source {
			return nil, errDuplicateRecord
		}
		rec, err := encodeRecord(b)
		if err != nil {
			return nil, err
		}
		payload.Write(rec)
	}
	if len(sorted) > banMaxRecords {
		return nil, errTooManyRecords
	}
	if int64(payload.Len()) > banMaxFileSize-int64(banHeaderLen+banTrailerLen) {
		return nil, errOversizedFile
	}

	body := make([]byte, 0, banHeaderLen+payload.Len())
	body = append(body, banMagic...)
	body = binary.BigEndian.AppendUint16(body, banVersion)
	body = binary.BigEndian.AppendUint32(body, uint32(len(sorted)))
	body = binary.BigEndian.AppendUint32(body, uint32(payload.Len()))
	body = append(body, payload.Bytes()...)

	checksum := sha256.Sum256(body)
	out := make([]byte, 0, len(body)+banTrailerLen)
	out = append(out, body...)
	out = append(out, checksum[:]...)

	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(out)
	out = append(out, mac.Sum(nil)...)
	return out, nil
}

// decodeBans parses and verifies the ban.dat format, returning the active
// records. It rejects truncation, size overflow, bad magic/version, checksum
// and HMAC mismatches, duplicate records, and invalid records.
func decodeBans(data []byte, key []byte) ([]Ban, error) {
	if int64(len(data)) > banMaxFileSize {
		return nil, errOversizedFile
	}
	if len(data) < banHeaderLen+banTrailerLen {
		return nil, errTruncatedFile
	}

	// Split magic, version, count, payloadLen, payload, checksum, hmac.
	body := data[:len(data)-banTrailerLen]
	checksum := data[len(data)-banTrailerLen : len(data)-32]
	macBytes := data[len(data)-32:]

	if string(data[:8]) != banMagic {
		return nil, errBadMagic
	}
	version := binary.BigEndian.Uint16(data[8:10])
	if version != banVersion {
		return nil, fmt.Errorf("%w: got %d want %d", errUnsupportedVersion, version, banVersion)
	}
	recordCount := binary.BigEndian.Uint32(data[10:14])
	payloadLen := binary.BigEndian.Uint32(data[14:18])
	if recordCount > banMaxRecords {
		return nil, errTooManyRecords
	}
	if uint64(payloadLen) != uint64(len(body)-banHeaderLen) {
		return nil, errTruncatedFile
	}

	// Checksum over magic..payload (everything before the checksum).
	wantChecksum := sha256.Sum256(body)
	if subtle.ConstantTimeCompare(wantChecksum[:], checksum) != 1 {
		return nil, errChecksumMismatch
	}

	// HMAC over magic..checksum (everything before the hmac).
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(body)
	_, _ = mac.Write(checksum)
	wantMAC := mac.Sum(nil)
	if subtle.ConstantTimeCompare(wantMAC, macBytes) != 1 {
		return nil, errHMACMismatch
	}

	payload := body[banHeaderLen:]
	bans := make([]Ban, 0, recordCount)
	seen := make(map[string]struct{}, recordCount)
	off := 0
	for i := uint32(0); i < recordCount; i++ {
		b, n, err := decodeRecord(payload[off:])
		if err != nil {
			return nil, err
		}
		off += n
		key2 := b.Reason + "\x00" + b.Source
		if _, ok := seen[key2]; ok {
			return nil, errDuplicateRecord
		}
		seen[key2] = struct{}{}
		bans = append(bans, b)
	}
	if off != len(payload) {
		return nil, errTruncatedFile
	}
	return bans, nil
}
