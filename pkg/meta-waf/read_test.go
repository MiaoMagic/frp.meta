package metawaf

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// fullBufferErrorReader returns exactly len(p) bytes together with a custom
// error in a single Read, then EOF. This is the F007 case where io.ReadFull
// would discard the error because the buffer was exactly filled.
type fullBufferErrorReader struct {
	data []byte
	err  error
	done bool
}

func (r *fullBufferErrorReader) Read(p []byte) (int, error) {
	if r.done {
		return 0, io.EOF
	}
	r.done = true
	n := copy(p, r.data)
	return n, r.err
}

func TestFullBufferErrorPreserved(t *testing.T) {
	e := New(ModeMonitor, 5) // inspection buffer is 6 bytes
	injected := errors.New("full-buffer failure")
	payload := []byte("abcdef") // exactly limit+1 bytes
	req := httptest.NewRequest(http.MethodPost, "/", &fullBufferErrorReader{data: payload, err: injected})
	req.Header.Set("User-Agent", "Mozilla/5.0")

	findings, got, err := inspectBodyOnly(e, req)
	if !HasFinding(findings, RuleOversizedRequest) {
		t.Fatalf("expected oversized finding for full-buffer body, got %v", findings)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("full-buffer data must be preserved, got %q want %q", got, payload)
	}
	if !errors.Is(err, injected) {
		t.Fatalf("full-buffer same-call error must be preserved, got %v", err)
	}
}

type zeroErrorReader struct {
	err  error
	done bool
}

func (r *zeroErrorReader) Read([]byte) (int, error) {
	if r.done {
		return 0, io.EOF
	}
	r.done = true
	return 0, r.err
}

func TestZeroByteErrorPreserved(t *testing.T) {
	e := New(ModeMonitor, 1024)
	injected := errors.New("zero-byte failure")
	req := httptest.NewRequest(http.MethodPost, "/", &zeroErrorReader{err: injected})
	req.Header.Set("User-Agent", "Mozilla/5.0")

	_, got, err := inspectBodyOnly(e, req)
	if len(got) != 0 {
		t.Fatalf("expected no data for zero-byte error, got %q", got)
	}
	if !errors.Is(err, injected) {
		t.Fatalf("zero-byte error must be preserved, got %v", err)
	}
}

// chunkReader returns data in fixed-size chunks with no error, exercising the
// multi-read path of readBoundedPrefix.
type chunkReader struct {
	data []byte
	size int
	off  int
}

func (r *chunkReader) Read(p []byte) (int, error) {
	if r.off >= len(r.data) {
		return 0, io.EOF
	}
	n := r.size
	if remaining := len(r.data) - r.off; remaining < n {
		n = remaining
	}
	if n > len(p) {
		n = len(p)
	}
	copy(p, r.data[r.off:r.off+n])
	r.off += n
	return n, nil
}

func TestMultipleNormalReadsComplete(t *testing.T) {
	e := New(ModeMonitor, 5)
	original := []byte("abcdefghijklmnopqrstuvwxyz")
	req := httptest.NewRequest(http.MethodPost, "/", &chunkReader{data: original, size: 2})
	req.Header.Set("User-Agent", "Mozilla/5.0")

	findings, got, err := inspectBodyOnly(e, req)
	if !HasFinding(findings, RuleOversizedRequest) {
		t.Fatalf("expected oversized finding, got %v", findings)
	}
	if err != nil {
		t.Fatalf("unexpected downstream error: %v", err)
	}
	if !bytes.Equal(got, original) {
		t.Fatalf("multi-read data must be complete, got %q want %q", got, original)
	}
}

// errorAfterPrefixReader returns a prefix with no error, then an error on the
// next Read call (n>0 then err, split across calls).
type errorAfterPrefixReader struct {
	prefix []byte
	err    error
	step   int
}

func (r *errorAfterPrefixReader) Read(p []byte) (int, error) {
	switch r.step {
	case 0:
		r.step = 1
		n := copy(p, r.prefix)
		return n, nil
	default:
		return 0, r.err
	}
}

func TestErrorAfterPrefixPreserved(t *testing.T) {
	e := New(ModeMonitor, 1024)
	injected := errors.New("later failure")
	payload := []byte("prefix-data")
	req := httptest.NewRequest(http.MethodPost, "/", &errorAfterPrefixReader{prefix: payload, err: injected})
	req.Header.Set("User-Agent", "Mozilla/5.0")

	_, got, err := inspectBodyOnly(e, req)
	if !bytes.Equal(got, payload) {
		t.Fatalf("prefix data must be preserved, got %q want %q", got, payload)
	}
	if !errors.Is(err, injected) {
		t.Fatalf("subsequent read error must be preserved, got %v", err)
	}
}
