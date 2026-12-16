package tls

import "io"

// EarlyDataExtension is the early_data extension (RFC 8446, Section 4.2.10).
//
// It is only sent when the connection offers 0-RTT, which is the case for QUIC connections that
// resume a session whose ticket allows early data. Otherwise it takes no space in the ClientHello,
// so it can be listed wherever the mimicked client puts it.
type EarlyDataExtension struct {
	offered bool
}

func (e *EarlyDataExtension) writeToUConn(*UConn) error { return nil }

func (e *EarlyDataExtension) Len() int {
	if !e.offered {
		return 0
	}
	return 4
}

func (e *EarlyDataExtension) Read(b []byte) (int, error) {
	if !e.offered {
		return 0, io.EOF
	}
	if len(b) < e.Len() {
		return 0, io.ErrShortBuffer
	}
	b[0] = byte(extensionEarlyData >> 8)
	b[1] = byte(extensionEarlyData)
	b[2], b[3] = 0, 0
	return e.Len(), io.EOF
}

func (e *EarlyDataExtension) UnmarshalJSON([]byte) error { return nil }

func (e *EarlyDataExtension) Write(b []byte) (int, error) { return len(b), nil }

// offerEarlyData turns the early_data extension of the ClientHello on or off.
// It reports whether the extension is sent.
func (uconn *UConn) offerEarlyData(offer bool) bool {
	sent := false
	for _, ext := range uconn.Extensions {
		if e, ok := ext.(*EarlyDataExtension); ok {
			e.offered = offer
			sent = offer
		}
	}
	return sent
}
