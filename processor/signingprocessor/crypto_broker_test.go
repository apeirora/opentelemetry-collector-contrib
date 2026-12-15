// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package signingprocessor

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"testing"

	cryptobrokerclientgo "github.com/open-crypto-broker/crypto-broker-client-go"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/processor/processortest"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/open-telemetry/opentelemetry-collector-contrib/internal/canonicaljson"
)

func TestValidateCryptoBroker(t *testing.T) {
	validRaw := Config{
		Algorithm:      "",
		CertificateRef: "",
		KeySource: KeySourceConfig{
			Type: KeySourceCryptoBroker,
			CryptoBroker: &CryptoBrokerConfig{
				Profile:        "audit-logs",
				PrivateKeyFile: "key.pem",
			},
		},
	}
	tests := []struct {
		name    string
		cfg     Config
		wantErr error
	}{
		{name: "raw key", cfg: validRaw},
		{
			name: "certificate defaults fingerprint",
			cfg: Config{
				Algorithm: "",
				KeySource: KeySourceConfig{
					Type: KeySourceCryptoBroker,
					CryptoBroker: &CryptoBrokerConfig{
						Profile:         "audit-logs",
						PrivateKeyFile:  "key.pem",
						CertificateFile: "cert.pem",
					},
				},
			},
		},
		{
			name: "key id",
			cfg: Config{
				Algorithm: "",
				KeySource: KeySourceConfig{
					Type:         KeySourceCryptoBroker,
					CryptoBroker: &CryptoBrokerConfig{Profile: "audit-logs", KeyID: "audit-signing-key"},
				},
			},
		},
		{
			name: "hybrid",
			cfg: Config{
				Algorithm: "",
				KeySource: KeySourceConfig{
					Type: KeySourceCryptoBroker,
					CryptoBroker: &CryptoBrokerConfig{
						Profile: "audit-logs-hybrid",
						ComponentKeys: []CryptoBrokerKeyConfig{
							{PrivateKeyFile: "ecdsa.pem"},
							{PrivateKeyFile: "ml-dsa.pem"},
						},
					},
				},
			},
		},
		{
			name:    "algorithm set",
			cfg:     Config{Algorithm: "RS256", KeySource: KeySourceConfig{Type: KeySourceCryptoBroker, CryptoBroker: &CryptoBrokerConfig{Profile: "audit-logs", PrivateKeyFile: "key.pem"}}},
			wantErr: errCryptoBrokerAlgorithm,
		},
		{
			name:    "missing block",
			cfg:     Config{KeySource: KeySourceConfig{Type: KeySourceCryptoBroker}},
			wantErr: errMissingKeySourceConfig,
		},
		{
			name:    "missing profile",
			cfg:     Config{KeySource: KeySourceConfig{Type: KeySourceCryptoBroker, CryptoBroker: &CryptoBrokerConfig{PrivateKeyFile: "key.pem"}}},
			wantErr: errors.New("key_source.crypto_broker.profile is required"),
		},
		{
			name: "profile too long",
			cfg: Config{KeySource: KeySourceConfig{Type: KeySourceCryptoBroker, CryptoBroker: &CryptoBrokerConfig{
				Profile:        string(bytes.Repeat([]byte("a"), cryptoBrokerProfileMaxLen+1)),
				PrivateKeyFile: "key.pem",
			}}},
			wantErr: errors.New("key_source.crypto_broker.profile exceeds maximum of 64 bytes"),
		},
		{
			name:    "bad signature format",
			cfg:     Config{KeySource: KeySourceConfig{Type: KeySourceCryptoBroker, CryptoBroker: &CryptoBrokerConfig{Profile: "audit-logs", SignatureFormat: "raw", PrivateKeyFile: "key.pem"}}},
			wantErr: errCryptoBrokerSignatureFormat,
		},
		{
			name:    "two key modes",
			cfg:     Config{KeySource: KeySourceConfig{Type: KeySourceCryptoBroker, CryptoBroker: &CryptoBrokerConfig{Profile: "audit-logs", PrivateKeyFile: "key.pem", KeyID: "id"}}},
			wantErr: errCryptoBrokerKeyMode,
		},
		{
			name:    "no key mode",
			cfg:     Config{KeySource: KeySourceConfig{Type: KeySourceCryptoBroker, CryptoBroker: &CryptoBrokerConfig{Profile: "audit-logs"}}},
			wantErr: errCryptoBrokerKeyMode,
		},
		{
			name: "one component key",
			cfg: Config{KeySource: KeySourceConfig{Type: KeySourceCryptoBroker, CryptoBroker: &CryptoBrokerConfig{
				Profile:       "audit-logs",
				ComponentKeys: []CryptoBrokerKeyConfig{{PrivateKeyFile: "only.pem"}},
			}}},
			wantErr: errCryptoBrokerComponentKeys,
		},
		{
			name: "component key missing file",
			cfg: Config{KeySource: KeySourceConfig{Type: KeySourceCryptoBroker, CryptoBroker: &CryptoBrokerConfig{
				Profile:       "audit-logs",
				ComponentKeys: []CryptoBrokerKeyConfig{{PrivateKeyFile: "ecdsa.pem"}, {}},
			}}},
			wantErr: errCryptoBrokerComponentKeyFile,
		},
		{
			name:    "certificate with key id",
			cfg:     Config{KeySource: KeySourceConfig{Type: KeySourceCryptoBroker, CryptoBroker: &CryptoBrokerConfig{Profile: "audit-logs", KeyID: "id", CertificateFile: "cert.pem"}}},
			wantErr: errCryptoBrokerCertificate,
		},
		{
			name:    "certificate ref without certificate",
			cfg:     Config{CertificateRef: CertificateRefFingerprint, KeySource: KeySourceConfig{Type: KeySourceCryptoBroker, CryptoBroker: &CryptoBrokerConfig{Profile: "audit-logs", KeyID: "id"}}},
			wantErr: errCryptoBrokerCertRef,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cfg.Validate()
			if tt.wantErr == nil {
				require.NoError(t, err)
				return
			}
			require.EqualError(t, err, tt.wantErr.Error())
		})
	}
	require.NoError(t, validRaw.Validate())
	require.Equal(t, SignatureFormatRAW, validRaw.KeySource.CryptoBroker.SignatureFormat)
}

func TestPrepareCryptoBrokerKeyMaterial(t *testing.T) {
	t.Run("pem line endings and base64", func(t *testing.T) {
		pemKey := []byte("-----BEGIN PRIVATE KEY-----\r\nMIIB\r\n-----END PRIVATE KEY-----\r\n")
		encoded := []byte(base64.StdEncoding.EncodeToString(pemKey))
		path := writeTempFile(t, encoded)
		cfg := &Config{KeySource: KeySourceConfig{Type: KeySourceCryptoBroker, CryptoBroker: &CryptoBrokerConfig{
			Profile:        "audit-logs",
			PrivateKeyFile: path,
		}}}
		material, err := prepareCryptoBroker(cfg)
		require.NoError(t, err)
		require.Equal(t, []byte("-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n"), material.keys.Single.RawKey)
		require.Equal(t, cryptobrokerclientgo.SignatureFormatRaw, *material.format)
		require.Empty(t, material.keyID)
	})

	t.Run("der preserved", func(t *testing.T) {
		der := []byte{0x30, 0x0d, 0x01, 0x02}
		path := writeTempFile(t, der)
		cfg := &Config{KeySource: KeySourceConfig{Type: KeySourceCryptoBroker, CryptoBroker: &CryptoBrokerConfig{
			Profile:         "audit-logs",
			SignatureFormat: SignatureFormatDER,
			PrivateKeyFile:  path,
		}}}
		material, err := prepareCryptoBroker(cfg)
		require.NoError(t, err)
		require.Equal(t, der, material.keys.Single.RawKey)
		require.Equal(t, cryptobrokerclientgo.SignatureFormatDER, *material.format)
	})

	t.Run("key id", func(t *testing.T) {
		cfg := &Config{KeySource: KeySourceConfig{Type: KeySourceCryptoBroker, CryptoBroker: &CryptoBrokerConfig{
			Profile: "audit-logs",
			KeyID:   "audit-signing-key",
		}}}
		material, err := prepareCryptoBroker(cfg)
		require.NoError(t, err)
		require.Equal(t, "audit-signing-key", material.keys.Single.KeyID)
		require.Equal(t, "audit-signing-key", material.keyID)
		require.Nil(t, material.keys.Single.RawKey)
	})

	t.Run("component key order", func(t *testing.T) {
		first := writeTempFile(t, []byte{0x01, 0x0d})
		second := writeTempFile(t, []byte{0x02, 0x0d})
		cfg := &Config{KeySource: KeySourceConfig{Type: KeySourceCryptoBroker, CryptoBroker: &CryptoBrokerConfig{
			Profile: "hybrid",
			ComponentKeys: []CryptoBrokerKeyConfig{
				{PrivateKeyFile: first},
				{PrivateKeyFile: second},
			},
		}}}
		material, err := prepareCryptoBroker(cfg)
		require.NoError(t, err)
		require.Nil(t, material.keys.Single)
		require.Equal(t, [][]byte{{0x01, 0x0d}, {0x02, 0x0d}}, [][]byte{material.keys.ComponentKeys[0].RawKey, material.keys.ComponentKeys[1].RawKey})
	})

	t.Run("certificate fingerprint", func(t *testing.T) {
		certPEM, keyPEM, _ := generateTestPEM(t)
		cfg := &Config{
			CertificateRef: CertificateRefFingerprint,
			KeySource: KeySourceConfig{Type: KeySourceCryptoBroker, CryptoBroker: &CryptoBrokerConfig{
				Profile:         "audit-logs",
				PrivateKeyFile:  writeTempFile(t, keyPEM),
				CertificateFile: writeTempFile(t, certPEM),
			}},
		}
		material, err := prepareCryptoBroker(cfg)
		require.NoError(t, err)
		cert, err := parseCertificatePEM(certPEM)
		require.NoError(t, err)
		want, err := certificateReference(cert, CertificateRefFingerprint)
		require.NoError(t, err)
		require.Equal(t, want, material.certRef)
	})

	t.Run("missing key file", func(t *testing.T) {
		cfg := &Config{KeySource: KeySourceConfig{Type: KeySourceCryptoBroker, CryptoBroker: &CryptoBrokerConfig{
			Profile:        "audit-logs",
			PrivateKeyFile: t.TempDir() + "/missing.pem",
		}}}
		_, err := prepareCryptoBroker(cfg)
		require.Error(t, err)
	})
}

type fakeBroker struct {
	result   brokerSignResult
	results  []brokerSignResult
	err      error
	calls    []cryptobrokerclientgo.SignDataPayload
	closed   bool
	closeErr error
}

func (f *fakeBroker) Sign(ctx context.Context, payload cryptobrokerclientgo.SignDataPayload) (brokerSignResult, error) {
	if err := ctx.Err(); err != nil {
		return brokerSignResult{}, err
	}
	cloned := payload
	cloned.Input = append([]byte(nil), payload.Input...)
	f.calls = append(f.calls, cloned)
	if f.err != nil {
		return brokerSignResult{}, f.err
	}
	if len(f.results) > 0 {
		return f.results[len(f.calls)-1], nil
	}
	return f.result, nil
}

func (f *fakeBroker) Close() error {
	f.closed = true
	return f.closeErr
}

func newBrokerProcessor(t *testing.T, broker brokerClient, certRef, keyID, formatName string) *signingProcessor {
	t.Helper()
	format := cryptobrokerclientgo.SignatureFormatRaw
	return &signingProcessor{
		config: &Config{KeySource: KeySourceConfig{Type: KeySourceCryptoBroker, CryptoBroker: &CryptoBrokerConfig{
			Profile:         "audit-logs",
			SignatureFormat: formatName,
		}}},
		logger:           zap.NewNop(),
		broker:           broker,
		brokerProfile:    "audit-logs",
		brokerFormat:     &format,
		brokerFormatName: formatName,
		brokerKeyID:      keyID,
		certRef:          certRef,
		nextLogs:         &logSink{},
	}
}

func TestConsumeLogsCryptoBroker(t *testing.T) {
	fake := &fakeBroker{result: brokerSignResult{
		Signature: []byte{0x01, 0x02, 0x03},
		Algorithm: "RSA",
		Profile:   "audit-logs",
		Operation: "SignData",
	}}
	sink := &logSink{}
	p := newBrokerProcessor(t, fake, "sha256:abc", "", SignatureFormatRAW)
	p.nextLogs = sink

	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	lr.Body().SetStr("user.login")
	lr.SetTimestamp(pcommon.Timestamp(1714041600000000000))
	var traceID pcommon.TraceID
	var spanID pcommon.SpanID
	copy(traceID[:], bytes.Repeat([]byte{0xab}, len(traceID)))
	copy(spanID[:], bytes.Repeat([]byte{0xcd}, len(spanID)))
	lr.SetTraceID(traceID)
	lr.SetSpanID(spanID)
	lr.Attributes().PutStr("audit.integrity.value", "stale")

	canonical, err := canonicaljson.SerializeLogRecord(lr, signingSerializeOptions)
	require.NoError(t, err)

	require.NoError(t, p.ConsumeLogs(t.Context(), ld))
	require.Len(t, sink.logs, 1)
	require.Len(t, fake.calls, 1)
	require.Equal(t, canonical, fake.calls[0].Input)
	require.Equal(t, "audit-logs", fake.calls[0].Profile)
	require.Equal(t, cryptobrokerclientgo.SignatureFormatRaw, *fake.calls[0].SignatureFormat)
	require.NotEmpty(t, fake.calls[0].Metadata.Id)
	require.Len(t, fake.calls[0].Metadata.Id, 36)
	require.Equal(t, hex.EncodeToString(traceID[:]), fake.calls[0].Metadata.TraceContext.TraceId)
	require.Equal(t, hex.EncodeToString(spanID[:]), fake.calls[0].Metadata.TraceContext.SpanId)
	require.Len(t, fake.calls[0].Metadata.TraceContext.TraceId, 32)
	require.Len(t, fake.calls[0].Metadata.TraceContext.SpanId, 16)

	rec := sink.logs[0].ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0)
	sig, ok := rec.Attributes().Get("audit.integrity.value")
	require.True(t, ok)
	require.Equal(t, base64.StdEncoding.EncodeToString([]byte{0x01, 0x02, 0x03}), sig.Str())
	signer, _ := rec.Attributes().Get("audit.integrity.signer")
	require.Equal(t, "collector", signer.Str())

	res := sink.logs[0].ResourceLogs().At(0).Resource().Attributes()
	algo, _ := res.Get("audit.integrity.algorithm")
	require.Equal(t, "RSA", algo.Str())
	profile, _ := res.Get("audit.integrity.profile")
	require.Equal(t, "audit-logs", profile.Str())
	format, _ := res.Get("audit.integrity.signature_format")
	require.Equal(t, SignatureFormatRAW, format.Str())
	cert, _ := res.Get("audit.integrity.certificate")
	require.Equal(t, "sha256:abc", cert.Str())
	_, hasKeyID := res.Get("audit.integrity.key_id")
	require.False(t, hasKeyID)
}

func TestConsumeLogsCryptoBrokerKeyIDAndEmptyTrace(t *testing.T) {
	fake := &fakeBroker{result: brokerSignResult{Signature: []byte("sig"), Algorithm: "ML-DSA-65", Profile: "audit-logs", Operation: "SignData"}}
	sink := &logSink{}
	p := newBrokerProcessor(t, fake, "", "audit-signing-key", SignatureFormatRAW)
	p.nextLogs = sink

	ld := plog.NewLogs()
	ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty().Body().SetStr("event")
	require.NoError(t, p.ConsumeLogs(t.Context(), ld))
	require.Nil(t, fake.calls[0].Metadata.TraceContext)
	res := sink.logs[0].ResourceLogs().At(0).Resource().Attributes()
	keyID, ok := res.Get("audit.integrity.key_id")
	require.True(t, ok)
	require.Equal(t, "audit-signing-key", keyID.Str())
	_, hasCert := res.Get("audit.integrity.certificate")
	require.False(t, hasCert)
}

func TestConsumeLogsCryptoBrokerErrorDoesNotForward(t *testing.T) {
	sink := &logSink{}
	p := newBrokerProcessor(t, &fakeBroker{err: errors.New("broker down")}, "", "", SignatureFormatRAW)
	p.nextLogs = sink
	ld := plog.NewLogs()
	ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty().Body().SetStr("event")
	err := p.ConsumeLogs(t.Context(), ld)
	require.ErrorContains(t, err, "broker down")
	require.Empty(t, sink.logs)
}

func TestConsumeLogsCryptoBrokerDescriptorChanged(t *testing.T) {
	fake := &fakeBroker{results: []brokerSignResult{
		{Signature: []byte("a"), Algorithm: "RSA", Profile: "audit-logs", Operation: "SignData"},
		{Signature: []byte("b"), Algorithm: "ML-DSA-65", Profile: "audit-logs", Operation: "SignData"},
	}}
	sink := &logSink{}
	p := newBrokerProcessor(t, fake, "", "", SignatureFormatRAW)
	p.nextLogs = sink
	ld := plog.NewLogs()
	scope := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty()
	scope.LogRecords().AppendEmpty().Body().SetStr("one")
	scope.LogRecords().AppendEmpty().Body().SetStr("two")
	err := p.ConsumeLogs(t.Context(), ld)
	require.EqualError(t, err, "crypto broker descriptor changed within one resource")
	require.Empty(t, sink.logs)
}

func TestCryptoBrokerDeprecationLoggedOnce(t *testing.T) {
	core, recorded := observer.New(zapcore.WarnLevel)
	fake := &fakeBroker{result: brokerSignResult{
		Signature:   []byte("sig"),
		Algorithm:   "RSA",
		Profile:     "legacy",
		Operation:   "SignData",
		Deprecation: "profile=legacy replaced_by=audit-logs",
	}}
	p := newBrokerProcessor(t, fake, "", "", SignatureFormatRAW)
	p.logger = zap.New(core)
	p.nextLogs = &logSink{}
	ld := plog.NewLogs()
	scope := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty()
	scope.LogRecords().AppendEmpty().Body().SetStr("one")
	scope.LogRecords().AppendEmpty().Body().SetStr("two")
	require.NoError(t, p.ConsumeLogs(t.Context(), ld))
	require.Equal(t, 1, recorded.Len())
	require.Equal(t, "profile=legacy replaced_by=audit-logs", recorded.All()[0].ContextMap()["deprecation"])
}

func TestSignWithBrokerGuards(t *testing.T) {
	p := &signingProcessor{config: &Config{KeySource: KeySourceConfig{Type: KeySourceCryptoBroker}}}
	_, _, err := p.signWithBroker(t.Context(), bytes.Repeat([]byte("a"), cryptoBrokerMaxInputBytes+1), pcommon.TraceID{}, pcommon.SpanID{})
	require.ErrorContains(t, err, "exceeds the crypto broker request limit")

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	fake := &fakeBroker{result: brokerSignResult{Signature: []byte("sig"), Algorithm: "RSA", Profile: "audit-logs"}}
	p.broker = fake
	_, _, err = p.signWithBroker(ctx, []byte("payload"), pcommon.TraceID{}, pcommon.SpanID{})
	require.ErrorIs(t, err, context.Canceled)
	require.Empty(t, fake.calls)

	p.broker = nil
	_, _, err = p.signWithBroker(t.Context(), []byte("payload"), pcommon.TraceID{}, pcommon.SpanID{})
	require.EqualError(t, err, "crypto broker client is not started")
}

func TestCryptoBrokerStartShutdown(t *testing.T) {
	keyFile := writeTempFile(t, []byte("-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n"))
	cfg := &Config{
		Algorithm:      "",
		CertificateRef: "",
		KeySource: KeySourceConfig{Type: KeySourceCryptoBroker, CryptoBroker: &CryptoBrokerConfig{
			Profile:        "audit-logs",
			PrivateKeyFile: keyFile,
		}},
	}
	require.NoError(t, cfg.Validate())
	factory := NewFactory()
	proc, err := factory.CreateLogs(t.Context(), processortest.NewNopSettings(factory.Type()), cfg, &logSink{})
	require.NoError(t, err)
	sp := proc.(*signingProcessor)
	fake := &fakeBroker{}
	sp.openBroker = func(context.Context) (brokerClient, error) { return fake, nil }
	require.NoError(t, sp.Start(t.Context(), componenttest.NewNopHost()))
	require.NoError(t, sp.Shutdown(t.Context()))
	require.True(t, fake.closed)
	require.NoError(t, sp.Shutdown(t.Context()))

	sp.openBroker = func(context.Context) (brokerClient, error) { return nil, errors.New("socket missing") }
	sp.broker = nil
	err = sp.Start(t.Context(), componenttest.NewNopHost())
	require.ErrorContains(t, err, "socket missing")
}

func TestDeprecationMessage(t *testing.T) {
	message := deprecationMessage(testDeprecation{
		profile: "legacy", replacedBy: "audit-logs", since: "2026-01-01", removeAfter: "2026-12-31", reason: "pq",
	})
	require.Equal(t, "profile=legacy replaced_by=audit-logs deprecated_since=2026-01-01 remove_after=2026-12-31 reason=pq", message)
}

type testDeprecation struct {
	profile, replacedBy, since, removeAfter, reason string
}

func (d testDeprecation) GetProfile() string         { return d.profile }
func (d testDeprecation) GetReplacedBy() string      { return d.replacedBy }
func (d testDeprecation) GetDeprecatedSince() string { return d.since }
func (d testDeprecation) GetRemoveAfter() string     { return d.removeAfter }
func (d testDeprecation) GetReason() string          { return d.reason }
