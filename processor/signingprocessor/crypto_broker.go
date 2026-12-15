// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package signingprocessor // import "github.com/open-telemetry/opentelemetry-collector-contrib/processor/signingprocessor"

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/google/uuid"
	cryptobrokerclientgo "github.com/open-crypto-broker/crypto-broker-client-go"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/processor"
	"go.uber.org/zap"
)

const (
	cryptoBrokerProfileMaxLen   = 64
	cryptoBrokerMaxRequestBytes = 2 * 1024 * 1024
	cryptoBrokerRequestReserve  = 64 * 1024
	cryptoBrokerMaxInputBytes   = cryptoBrokerMaxRequestBytes - cryptoBrokerRequestReserve
	cryptoBrokerOperation       = "SignData"
)

type integrityStamp struct {
	algorithm string
	profile   string
}

type brokerSignResult struct {
	Signature   []byte
	Algorithm   string
	Profile     string
	Operation   string
	Deprecation string
}

type brokerClient interface {
	Sign(ctx context.Context, payload cryptobrokerclientgo.SignDataPayload) (brokerSignResult, error)
	Close() error
}

type deprecationView interface {
	GetProfile() string
	GetReplacedBy() string
	GetDeprecatedSince() string
	GetRemoveAfter() string
	GetReason() string
}

type cryptoBrokerLibrary struct {
	lib *cryptobrokerclientgo.Library
}

func openCryptoBrokerLibrary(ctx context.Context) (brokerClient, error) {
	lib, err := cryptobrokerclientgo.NewLibrary(ctx)
	if err != nil {
		return nil, err
	}
	return &cryptoBrokerLibrary{lib: lib}, nil
}

func (c *cryptoBrokerLibrary) Close() error {
	if c == nil || c.lib == nil {
		return nil
	}
	return c.lib.Close()
}

func (c *cryptoBrokerLibrary) Sign(ctx context.Context, payload cryptobrokerclientgo.SignDataPayload) (brokerSignResult, error) {
	resp, err := c.lib.SignData(ctx, payload)
	if err != nil {
		return brokerSignResult{}, err
	}
	if resp == nil {
		return brokerSignResult{}, errors.New("crypto broker SignData returned a nil response")
	}
	result := brokerSignResult{Signature: append([]byte(nil), resp.GetSignature()...)}
	if desc := resp.GetDescriptor_(); desc != nil {
		result.Profile = desc.GetProfile()
		result.Algorithm = desc.GetAlgorithm()
		result.Operation = desc.GetOperation()
	}
	if meta := resp.GetMetadata(); meta != nil {
		if dep := meta.GetDeprecation(); dep != nil {
			result.Deprecation = deprecationMessage(dep)
		}
	}
	if len(result.Signature) == 0 {
		return brokerSignResult{}, errors.New("crypto broker SignData returned an empty signature")
	}
	if result.Profile == "" || result.Algorithm == "" {
		return brokerSignResult{}, errors.New("crypto broker SignData returned an incomplete crypto descriptor")
	}
	if result.Operation != "" && result.Operation != cryptoBrokerOperation {
		return brokerSignResult{}, fmt.Errorf("crypto broker SignData returned operation %q", result.Operation)
	}
	return result, nil
}

func deprecationMessage(dep deprecationView) string {
	message := "profile=" + dep.GetProfile()
	if replacedBy := dep.GetReplacedBy(); replacedBy != "" {
		message += " replaced_by=" + replacedBy
	}
	if since := dep.GetDeprecatedSince(); since != "" {
		message += " deprecated_since=" + since
	}
	if removeAfter := dep.GetRemoveAfter(); removeAfter != "" {
		message += " remove_after=" + removeAfter
	}
	if reason := dep.GetReason(); reason != "" {
		message += " reason=" + reason
	}
	return message
}

func newCryptoBrokerProcessor(cfg *Config, settings processor.Settings) (*signingProcessor, error) {
	material, err := prepareCryptoBroker(cfg)
	if err != nil {
		return nil, err
	}
	if settings.Logger != nil {
		settings.Logger.Info("Initializing crypto broker signer",
			zap.String("profile", material.profile),
			zap.String("key_mode", material.keyMode),
		)
	}
	return &signingProcessor{
		config:           cfg,
		logger:           settings.Logger,
		certRef:          material.certRef,
		brokerProfile:    material.profile,
		brokerFormat:     material.format,
		brokerFormatName: material.formatName,
		brokerKeys:       material.keys,
		brokerKeyID:      material.keyID,
		openBroker:       openCryptoBrokerLibrary,
	}, nil
}

type brokerMaterial struct {
	profile    string
	formatName string
	format     *cryptobrokerclientgo.SignatureFormat
	keys       cryptobrokerclientgo.SignKeySource
	keyID      string
	keyMode    string
	certRef    string
}

func prepareCryptoBroker(cfg *Config) (*brokerMaterial, error) {
	if cfg.KeySource.CryptoBroker == nil {
		return nil, errMissingKeySourceConfig
	}
	cb := cfg.KeySource.CryptoBroker
	formatName := cb.SignatureFormat
	if formatName == "" {
		formatName = SignatureFormatRAW
	}
	format, err := signatureFormatValue(formatName)
	if err != nil {
		return nil, err
	}
	keys, keyID, keyMode, err := brokerKeySource(cb)
	if err != nil {
		return nil, err
	}
	var certRef string
	if cb.CertificateFile != "" {
		data, readErr := os.ReadFile(cb.CertificateFile)
		if readErr != nil {
			return nil, fmt.Errorf("failed to read crypto broker certificate %q: %w", cb.CertificateFile, readErr)
		}
		cert, parseErr := parseCertificatePEM(data)
		if parseErr != nil {
			return nil, parseErr
		}
		certRef, err = certificateReference(cert, cfg.CertificateRef)
		if err != nil {
			return nil, err
		}
	}
	return &brokerMaterial{
		profile:    cb.Profile,
		formatName: formatName,
		format:     &format,
		keys:       keys,
		keyID:      keyID,
		keyMode:    keyMode,
		certRef:    certRef,
	}, nil
}

func signatureFormatValue(name string) (cryptobrokerclientgo.SignatureFormat, error) {
	switch name {
	case SignatureFormatRAW:
		return cryptobrokerclientgo.SignatureFormatRaw, nil
	case SignatureFormatDER:
		return cryptobrokerclientgo.SignatureFormatDER, nil
	case SignatureFormatPEM:
		return cryptobrokerclientgo.SignatureFormatPEM, nil
	case SignatureFormatCMS:
		return cryptobrokerclientgo.SignatureFormatCMS, nil
	default:
		return 0, errCryptoBrokerSignatureFormat
	}
}

func brokerKeySource(cfg *CryptoBrokerConfig) (cryptobrokerclientgo.SignKeySource, string, string, error) {
	switch {
	case cfg.KeyID != "":
		return cryptobrokerclientgo.SignKeySource{Single: &cryptobrokerclientgo.KeySource{KeyID: cfg.KeyID}}, cfg.KeyID, "key_id", nil
	case len(cfg.ComponentKeys) > 0:
		keys := make([]cryptobrokerclientgo.KeySource, len(cfg.ComponentKeys))
		for i, component := range cfg.ComponentKeys {
			raw, err := readBrokerKey(component.PrivateKeyFile)
			if err != nil {
				return cryptobrokerclientgo.SignKeySource{}, "", "", err
			}
			keys[i] = cryptobrokerclientgo.KeySource{RawKey: raw}
		}
		return cryptobrokerclientgo.SignKeySource{ComponentKeys: keys}, "", "component_keys", nil
	default:
		if cfg.PrivateKeyFile == "" {
			return cryptobrokerclientgo.SignKeySource{}, "", "", errCryptoBrokerKeyMode
		}
		raw, err := readBrokerKey(cfg.PrivateKeyFile)
		if err != nil {
			return cryptobrokerclientgo.SignKeySource{}, "", "", err
		}
		return cryptobrokerclientgo.SignKeySource{Single: &cryptobrokerclientgo.KeySource{RawKey: raw}}, "", "raw_key", nil
	}
}

func readBrokerKey(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read crypto broker private key %q: %w", path, err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("crypto broker private key %q is empty", path)
	}
	decoded := decodeIfBase64(data)
	if strings.Contains(string(decoded), "-----BEGIN") {
		decoded = normalizeLineEndings(decoded)
		if len(bytes.TrimSpace(decoded)) == 0 {
			return nil, fmt.Errorf("crypto broker private key %q is empty", path)
		}
		return decoded, nil
	}
	return data, nil
}

func parseCertificatePEM(certPEM []byte) (*x509.Certificate, error) {
	if len(certPEM) == 0 {
		return nil, errors.New("certificate data is empty")
	}
	certPEM = normalizeLineEndings(decodeIfBase64(certPEM))
	if !strings.Contains(string(certPEM), "-----BEGIN") {
		return nil, fmt.Errorf("certificate data does not appear to be PEM format (data length: %d, first 100 bytes: %q)", len(certPEM), string(certPEM[:min(100, len(certPEM))]))
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM certificate (data length: %d, first 100 bytes: %q)", len(certPEM), string(certPEM[:min(100, len(certPEM))]))
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse certificate: %w", err)
	}
	return cert, nil
}

func (p *signingProcessor) signWithBroker(ctx context.Context, payload []byte, traceID pcommon.TraceID, spanID pcommon.SpanID) (integrityStamp, []byte, error) {
	if len(payload) > cryptoBrokerMaxInputBytes {
		return integrityStamp{}, nil, fmt.Errorf("canonical payload is %d bytes and exceeds the crypto broker request limit of %d bytes", len(payload), cryptoBrokerMaxInputBytes)
	}
	if err := ctx.Err(); err != nil {
		return integrityStamp{}, nil, err
	}
	if p.broker == nil {
		return integrityStamp{}, nil, errors.New("crypto broker client is not started")
	}
	result, err := p.broker.Sign(ctx, cryptobrokerclientgo.SignDataPayload{
		Profile:         p.brokerProfile,
		KeySource:       p.brokerKeys,
		Input:           payload,
		SignatureFormat: p.brokerFormat,
		Metadata: &cryptobrokerclientgo.Metadata{
			Id:           uuid.NewString(),
			TraceContext: brokerTraceContext(traceID, spanID),
		},
	})
	if err != nil {
		return integrityStamp{}, nil, err
	}
	if result.Deprecation != "" && p.logger != nil {
		message := result.Deprecation
		p.deprecationOnce.Do(func() {
			p.logger.Warn("crypto broker signing profile is deprecated", zap.String("deprecation", message))
		})
	}
	return integrityStamp{algorithm: result.Algorithm, profile: result.Profile}, result.Signature, nil
}

func brokerTraceContext(traceID pcommon.TraceID, spanID pcommon.SpanID) *cryptobrokerclientgo.TraceContext {
	if traceID.IsEmpty() {
		return nil
	}
	return &cryptobrokerclientgo.TraceContext{
		TraceId: traceID.String(),
		SpanId:  spanID.String(),
	}
}
