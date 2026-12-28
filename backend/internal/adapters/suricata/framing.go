package suricata

import (
	"bufio"
	"bytes"
	"errors"
	"io"
)

const (
	// maxMessageBytes bounds one syslog message.
	maxMessageBytes = 64 << 10
	// maxSkippedBytes bounds the length announced by a message too long to
	// be kept: beyond, the connection is closed.
	maxSkippedBytes = 16 << 20
	// maxLengthDigits holds maxSkippedBytes.
	maxLengthDigits = 8
)

var (
	errMessageTooLong = errors.New("syslog message too long")
	errFraming        = errors.New("invalid syslog framing")
)

// readMessage reads one message of a TCP stream (RFC 6587): preceded by its
// length, or ended by a line feed. A message of either kind starts with
// something else than a digit, so that each one tells its own framing. After
// errMessageTooLong the reading goes on with the next message; the bytes
// returned are only valid until then.
func readMessage(reader *bufio.Reader) ([]byte, error) {
	first, err := reader.Peek(1)
	if err != nil {
		return nil, err
	}
	if first[0] >= '1' && first[0] <= '9' {
		return readCounted(reader)
	}
	line, err := reader.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		for errors.Is(err, bufio.ErrBufferFull) {
			_, err = reader.ReadSlice('\n')
		}
		if err == nil {
			err = errMessageTooLong
		}
		return nil, err
	}
	if errors.Is(err, io.EOF) && len(line) > 0 {
		return line, nil // the last one may lack its line feed
	}
	return line, err
}

func readCounted(reader *bufio.Reader) ([]byte, error) {
	length := 0
	for digits := 0; ; digits++ {
		char, err := reader.ReadByte()
		if err != nil {
			return nil, unexpected(err)
		}
		if char == ' ' {
			break
		}
		if char < '0' || char > '9' || digits == maxLengthDigits {
			return nil, errFraming
		}
		length = 10*length + int(char-'0')
	}
	if length > maxSkippedBytes {
		return nil, errFraming
	}
	if length > maxMessageBytes {
		if _, err := reader.Discard(length); err != nil {
			return nil, unexpected(err)
		}
		return nil, errMessageTooLong
	}
	message, err := reader.Peek(length)
	if err != nil {
		return nil, unexpected(err)
	}
	_, err = reader.Discard(length)
	return message, err
}

// unexpected: a stream that ends inside a message.
func unexpected(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// eventOf finds the EVE event in a syslog message, whatever its header (RFC
// 5424, RFC 3164, or none): the JSON object that ends it.
func eventOf(message []byte) []byte {
	message = trimmed(message)
	start := bytes.Index(message, []byte(`{"`))
	if start < 0 {
		return nil
	}
	return message[start:]
}

func trimmed(message []byte) []byte { return bytes.TrimRight(message, "\x00\r\n\t ") }
