package proto

import (
	utls "github.com/refraction-networking/utls"
)

// Win11SChannelSpec builds a fresh Windows 11 25H2 mstsc.exe SChannel TLS
// ClientHelloSpec matching the live-captured wire profile (32-byte
// legacy_session_id, 0x0301 record version, no GREASE, no ALPN, optional SNI,
// 20 ciphers without 0x1303, 10 extensions in exact SChannel order, 3 KeyShares,
// 12 RSA-PSS-first signature algorithms). A fresh spec with independent
// extension structs and slices is returned on every call because uTLS mutates
// KeyShare data during ApplyPreset.
func Win11SChannelSpec(sni string) utls.ClientHelloSpec {
	exts := make([]utls.TLSExtension, 0, 11)
	if sni != "" {
		exts = append(exts, &utls.SNIExtension{ServerName: sni})
	}
	exts = append(exts,
		&utls.SupportedVersionsExtension{
			Versions: []uint16{
				utls.VersionTLS13,
				utls.VersionTLS12,
				utls.VersionTLS11,
				utls.VersionTLS10,
			},
		},
		&utls.SignatureAlgorithmsExtension{
			SupportedSignatureAlgorithms: []utls.SignatureScheme{
				utls.PSSWithSHA256,
				utls.PSSWithSHA384,
				utls.PSSWithSHA512,
				utls.PKCS1WithSHA256,
				utls.PKCS1WithSHA384,
				utls.SignatureScheme(0x0201), // PKCS1WithSHA1
				utls.ECDSAWithP256AndSHA256,
				utls.ECDSAWithP384AndSHA384,
				utls.SignatureScheme(0x0203), // ECDSAWithSHA1
				utls.SignatureScheme(0x0202), // DSAWithSHA1
				utls.PKCS1WithSHA512,
				utls.ECDSAWithP521AndSHA512,
			},
		},
		&utls.SessionTicketExtension{},
		&utls.SupportedCurvesExtension{
			Curves: []utls.CurveID{
				utls.X25519,
				utls.CurveP256,
				utls.CurveP384,
			},
		},
		&utls.SupportedPointsExtension{
			SupportedPoints: []uint8{0x00},
		},
		&utls.KeyShareExtension{
			KeyShares: []utls.KeyShare{
				{Group: utls.X25519},
				{Group: utls.CurveP256},
				{Group: utls.CurveP384},
			},
		},
		&utls.GenericExtension{Id: 49}, // post_handshake_auth
		&utls.ExtendedMasterSecretExtension{},
		&utls.RenegotiationInfoExtension{Renegotiation: utls.RenegotiateOnceAsClient},
		&utls.PSKKeyExchangeModesExtension{
			Modes: []uint8{utls.PskModeDHE},
		},
	)

	return utls.ClientHelloSpec{
		TLSVersMin:         utls.VersionTLS12,
		TLSVersMax:         utls.VersionTLS13,
		CompressionMethods: []uint8{0x00},
		CipherSuites: []uint16{
			utls.TLS_AES_256_GCM_SHA384,
			utls.TLS_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			0xc024, // TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384
			utls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
			0xc028, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384
			utls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
			utls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
			utls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
			utls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
			utls.TLS_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_RSA_WITH_AES_128_GCM_SHA256,
			0x003d, // TLS_RSA_WITH_AES_256_CBC_SHA256
			utls.TLS_RSA_WITH_AES_128_CBC_SHA256,
			utls.TLS_RSA_WITH_AES_256_CBC_SHA,
			utls.TLS_RSA_WITH_AES_128_CBC_SHA,
		},
		Extensions: exts,
	}
}

// ApplyUTLSKnock builds uConn's ClientHello handshake state, computes the
// full-ClientHello-bound knock using psk, injects it into ClientHello.Random,
// and re-marshals ClientHello while preserving KeyShares and SessionId.
func ApplyUTLSKnock(uConn *utls.UConn, psk []byte) error {
	if err := uConn.BuildHandshakeState(); err != nil {
		return err
	}
	knock, err := GenerateKnock(psk, uConn.HandshakeState.Hello.Raw)
	if err != nil {
		return err
	}
	if err := uConn.SetClientRandom(knock); err != nil {
		return err
	}
	return uConn.MarshalClientHello()
}
