package tls

import (
	"context"
	"testing"

	"golang.org/x/crypto/cryptobyte"
)

type earlyDataResult struct {
	hellos        [][]byte
	didResume     bool
	earlySecret   bool
	earlyRejected bool
}

// clientHelloExtensions returns the extensions of a ClientHello handshake message, in order.
func clientHelloExtensions(t *testing.T, hello []byte) (ids []uint16, data map[uint16][]byte) {
	t.Helper()
	s := cryptobyte.String(hello)
	var body, sid, suites, compression, exts cryptobyte.String
	if !s.Skip(1) || !s.ReadUint24LengthPrefixed(&body) || !body.Skip(2+32) ||
		!body.ReadUint8LengthPrefixed(&sid) || !body.ReadUint16LengthPrefixed(&suites) ||
		!body.ReadUint8LengthPrefixed(&compression) || !body.ReadUint16LengthPrefixed(&exts) {
		t.Fatal("malformed ClientHello")
	}
	data = make(map[uint16][]byte)
	for !exts.Empty() {
		var id uint16
		var ext cryptobyte.String
		if !exts.ReadUint16(&id) || !exts.ReadUint16LengthPrefixed(&ext) {
			t.Fatal("malformed extension")
		}
		ids = append(ids, id)
		data[id] = ext
	}
	return ids, data
}

func runEarlyDataHandshake(t *testing.T, clientConfig, serverConfig *Config) earlyDataResult {
	t.Helper()
	client := UQUICClient(&QUICConfig{TLSConfig: clientConfig}, HelloCustom)
	defer client.Close()
	spec := go127ClientHelloSpec([]SignatureScheme{ECDSAWithP256AndSHA256, PSSWithSHA256, Ed25519})
	spec.Extensions[2] = &SupportedCurvesExtension{Curves: []CurveID{X25519, CurveP256}}
	spec.Extensions = append(spec.Extensions,
		&ALPNExtension{AlpnProtocols: []string{"h3"}},
		&PSKKeyExchangeModesExtension{Modes: []uint8{PskModeDHE}},
		&EarlyDataExtension{},
		&QUICTransportParametersExtension{},
		&GREASEEncryptedClientHelloExtension{
			CandidateCipherSuites: []HPKESymmetricCipherSuite{{KdfId: 1, AeadId: 1}},
			NSSPayloadLen:         true,
		},
		&UtlsPreSharedKeyExtension{OmitEmptyPsk: true},
	)
	if err := client.ApplyPreset(spec); err != nil {
		t.Fatal(err)
	}
	client.SetTransportParameters(nil)
	server := QUICServer(&QUICConfig{TLSConfig: serverConfig})
	defer server.Close()
	server.SetTransportParameters(nil)

	ctx := context.Background()
	if err := client.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := server.Start(ctx); err != nil {
		t.Fatal(err)
	}
	var res earlyDataResult
	for idle, fromClient := 0, true; idle < 2; {
		var e QUICEvent
		if fromClient {
			e = client.NextEvent()
		} else {
			e = server.NextEvent()
		}
		if e.Kind == QUICNoEvent {
			idle++
			fromClient = !fromClient
			continue
		}
		idle = 0
		switch e.Kind {
		case QUICWriteData:
			var err error
			if fromClient {
				if e.Level == QUICEncryptionLevelInitial {
					res.hellos = append(res.hellos, append([]byte{}, e.Data...))
				}
				err = server.HandleData(e.Level, e.Data)
			} else {
				err = client.HandleData(e.Level, e.Data)
			}
			if err != nil {
				t.Fatal(err)
			}
		case QUICSetWriteSecret:
			if fromClient && e.Level == QUICEncryptionLevelEarly {
				res.earlySecret = true
			}
		case QUICRejectedEarlyData:
			res.earlyRejected = true
		case QUICHandshakeDone:
			if !fromClient {
				if err := server.SendSessionTicket(QUICSessionTicketOptions{EarlyData: true}); err != nil {
					t.Fatal(err)
				}
			}
		case QUICErrorEvent:
			t.Fatal(e.Err)
		}
	}
	res.didResume = client.ConnectionState().DidResume
	return res
}

func TestUQUICEarlyData(t *testing.T) {
	clientConfig := testConfigClient.Clone()
	clientConfig.MinVersion = VersionTLS13
	clientConfig.NextProtos = []string{"h3"}
	clientConfig.ClientSessionCache = NewLRUClientSessionCache(1)
	clientConfig.OmitEmptyPsk = true
	serverConfig := testConfigServer.Clone()
	serverConfig.MinVersion = VersionTLS13
	serverConfig.NextProtos = []string{"h3"}

	first := runEarlyDataHandshake(t, clientConfig, serverConfig)
	if first.didResume || first.earlySecret || len(first.hellos) != 1 {
		t.Fatalf("first connection: resumed %v, early data %v, %d ClientHellos", first.didResume, first.earlySecret, len(first.hellos))
	}
	ids, exts := clientHelloExtensions(t, first.hellos[0])
	if _, ok := exts[extensionEarlyData]; ok {
		t.Errorf("first ClientHello offers early data: %v", ids)
	}
	if _, ok := exts[extensionPreSharedKey]; ok {
		t.Errorf("first ClientHello has a pre_shared_key extension: %v", ids)
	}
	// type, kdf, aead, config id, enc and the payload length take 42 bytes
	firstPayload := len(exts[extensionEncryptedClientHello]) - 42
	if firstPayload <= 16 || firstPayload%32 != 16 {
		t.Errorf("GREASE ECH payload of %d bytes is not a multiple of 32 plus the tag", firstPayload)
	}

	second := runEarlyDataHandshake(t, clientConfig, serverConfig)
	if !second.didResume || !second.earlySecret || second.earlyRejected || len(second.hellos) != 1 {
		t.Fatalf("second connection: resumed %v, early data %v, rejected %v, %d ClientHellos",
			second.didResume, second.earlySecret, second.earlyRejected, len(second.hellos))
	}
	ids, exts = clientHelloExtensions(t, second.hellos[0])
	if ext, ok := exts[extensionEarlyData]; !ok || len(ext) != 0 {
		t.Errorf("second ClientHello does not offer early data: %v", ids)
	}
	if ids[len(ids)-1] != extensionPreSharedKey {
		t.Errorf("pre_shared_key is not the last extension: %v", ids)
	}
	// the inner ClientHello NSS sizes the payload for holds the PSK extension and a reference to early_data
	psk := 4 + len(exts[extensionPreSharedKey])
	secondPayload := len(exts[extensionEncryptedClientHello]) - 42
	if secondPayload%32 != 16 {
		t.Errorf("GREASE ECH payload of %d bytes is not a multiple of 32 plus the tag", secondPayload)
	}
	if grown := secondPayload - firstPayload; grown < psk+2-31 || grown > psk+2+31 {
		t.Errorf("GREASE ECH payload grew by %d bytes for a PSK extension of %d bytes", grown, psk)
	}

	// A HelloRetryRequest rules out early data, the second ClientHello must not offer it.
	serverConfig.CurvePreferences = []CurveID{CurveP256}
	third := runEarlyDataHandshake(t, clientConfig, serverConfig)
	if !third.didResume || len(third.hellos) != 2 {
		t.Fatalf("third connection: resumed %v, %d ClientHellos", third.didResume, len(third.hellos))
	}
	if !third.earlyRejected {
		t.Error("early data was not reported as rejected")
	}
	if _, exts = clientHelloExtensions(t, third.hellos[0]); exts[extensionEarlyData] == nil {
		t.Error("first ClientHello does not offer early data")
	}
	ids, exts = clientHelloExtensions(t, third.hellos[1])
	if _, ok := exts[extensionEarlyData]; ok {
		t.Errorf("ClientHello after a HelloRetryRequest offers early data: %v", ids)
	}
	if ids[len(ids)-1] != extensionPreSharedKey {
		t.Errorf("pre_shared_key is not the last extension after a HelloRetryRequest: %v", ids)
	}
}
