package metaratelimit

import (
	"bytes"
	"testing"
	"time"
)

func testKey() []byte {
	return bytes.Repeat([]byte{0xAB}, 32)
}

func testBan(source string, created, expires time.Time) Ban {
	return Ban{
		RecordType: RecordFailClosedBan,
		Source:     source,
		Reason:     "ip",
		CreatedAt:  created,
		ExpiresAt:  expires,
	}
}

func TestEncodeDecodeRoundTrip(t *testing.T) {
	now := time.Unix(1700000000, 0)
	bans := []Ban{
		testBan("192.0.2.1", now, now.Add(time.Hour)),
		testBan("2001:db8::1", now.Add(time.Minute), now.Add(2*time.Hour)),
	}
	data, err := encodeBans(bans, testKey())
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	got, err := decodeBans(data, testKey())
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(got) != len(bans) {
		t.Fatalf("expected %d records, got %d", len(bans), len(got))
	}
	// Sorted by (reason, source).
	if got[0].Source != "192.0.2.1" || got[1].Source != "2001:db8::1" {
		t.Fatalf("unexpected order: %+v", got)
	}
	for i := range bans {
		if got[i].Source != bans[i].Source || got[i].ExpiresAt.Unix() != bans[i].ExpiresAt.Unix() {
			t.Fatalf("record mismatch at %d: %+v", i, got[i])
		}
	}
}

func TestChecksumMismatchRejected(t *testing.T) {
	now := time.Unix(1700000000, 0)
	data, _ := encodeBans([]Ban{testBan("192.0.2.1", now, now.Add(time.Hour))}, testKey())
	// Flip a byte inside the payload (before the checksum).
	data[18] ^= 0xFF
	if _, err := decodeBans(data, testKey()); err == nil {
		t.Fatal("expected checksum mismatch to be rejected")
	}
}

func TestHMACWrongKeyRejected(t *testing.T) {
	now := time.Unix(1700000000, 0)
	data, _ := encodeBans([]Ban{testBan("192.0.2.1", now, now.Add(time.Hour))}, testKey())
	wrongKey := bytes.Repeat([]byte{0xCD}, 32)
	if _, err := decodeBans(data, wrongKey); err != errHMACMismatch {
		t.Fatalf("expected HMAC mismatch, got %v", err)
	}
}

func TestTruncatedFileRejected(t *testing.T) {
	now := time.Unix(1700000000, 0)
	data, _ := encodeBans([]Ban{testBan("192.0.2.1", now, now.Add(time.Hour))}, testKey())
	if _, err := decodeBans(data[:len(data)-1], testKey()); err == nil {
		t.Fatal("expected truncated file to be rejected")
	}
}

func TestUnsupportedVersionRejected(t *testing.T) {
	now := time.Unix(1700000000, 0)
	data, _ := encodeBans([]Ban{testBan("192.0.2.1", now, now.Add(time.Hour))}, testKey())
	// Version is bytes 8..10, big-endian uint16.
	data[8] = 0
	data[9] = 2
	if _, err := decodeBans(data, testKey()); err == nil {
		t.Fatal("expected unsupported version to be rejected")
	}
}

func TestBadMagicRejected(t *testing.T) {
	now := time.Unix(1700000000, 0)
	data, _ := encodeBans([]Ban{testBan("192.0.2.1", now, now.Add(time.Hour))}, testKey())
	copy(data[:8], "XXXXXXXX")
	if _, err := decodeBans(data, testKey()); err != errBadMagic {
		t.Fatalf("expected bad magic, got %v", err)
	}
}

func TestDuplicateRecordRejected(t *testing.T) {
	now := time.Unix(1700000000, 0)
	bans := []Ban{
		testBan("192.0.2.1", now, now.Add(time.Hour)),
		testBan("192.0.2.1", now, now.Add(2*time.Hour)),
	}
	if _, err := encodeBans(bans, testKey()); err != errDuplicateRecord {
		t.Fatalf("expected duplicate record rejection, got %v", err)
	}
}

func TestInvalidTimeRejected(t *testing.T) {
	now := time.Unix(1700000000, 0)
	bad := testBan("192.0.2.1", now.Add(time.Hour), now) // expires before created
	if _, err := encodeBans([]Ban{bad}, testKey()); err != errInvalidTime {
		t.Fatalf("expected invalid time rejection, got %v", err)
	}
}

func TestOversizedRecordCountRejected(t *testing.T) {
	now := time.Unix(1700000000, 0)
	data, _ := encodeBans([]Ban{testBan("192.0.2.1", now, now.Add(time.Hour))}, testKey())
	// Record count is bytes 10..14.
	data[10] = 0xFF
	data[11] = 0xFF
	data[12] = 0xFF
	data[13] = 0xFF
	if _, err := decodeBans(data, testKey()); err != errTooManyRecords {
		t.Fatalf("expected too-many-records rejection, got %v", err)
	}
}

func TestUnknownRecordTypeRejected(t *testing.T) {
	now := time.Unix(1700000000, 0)
	ban := testBan("192.0.2.1", now, now.Add(time.Hour))
	ban.RecordType = RecordType(99)
	if _, err := encodeBans([]Ban{ban}, testKey()); err == nil {
		t.Fatal("expected unknown record type to be rejected on encode")
	}
}
