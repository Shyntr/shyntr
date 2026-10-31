package utils

import (
	"context"
	stdcrypto "crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"time"

	"github.com/Shyntr/shyntr/config"
	"github.com/Shyntr/shyntr/internal/application/port"
	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/Shyntr/shyntr/pkg/crypto"
	"github.com/Shyntr/shyntr/pkg/logger"
	jose "github.com/go-jose/go-jose/v4"
	"go.uber.org/zap"
)

// Signing algorithms the key ring manages. Every stored key carries exactly one.
const (
	AlgRS256 = "RS256"
	AlgES256 = "ES256"
)

type KeyManager interface {
	GetActivePrivateKey(ctx context.Context, use string) (*rsa.PrivateKey, string, error)
	GetDecryptionKeys(ctx context.Context) (map[string]*rsa.PrivateKey, error)
	GetPublicJWKS(ctx context.Context) (*jose.JSONWebKeySet, error)
	GetActiveKeys(ctx context.Context, use string) (*rsa.PrivateKey, *x509.Certificate, string, error)
	RotateKeys(ctx context.Context) error
	ImportKey(ctx context.Context, use string, privKey *rsa.PrivateKey, certPEM []byte) (*model.CryptoKey, error)

	// GetActiveSigner returns the ACTIVE signing key of one algorithm together with its
	// JWKS kid. "RS256" is the RSA key GetActivePrivateKey returns (same kid); "ES256"
	// is a dedicated EC P-256 key, generated on first use. Both values come from one
	// lookup so a promotion between two calls can never pair a key with another kid.
	GetActiveSigner(ctx context.Context, alg string) (stdcrypto.Signer, string, error)
	// GetVerificationKeys returns every PENDING, ACTIVE and PASSIVE signing key, RSA and
	// EC, by kid: the set a Shyntr-issued JWT may legitimately have been signed with.
	GetVerificationKeys(ctx context.Context) (map[string]stdcrypto.PublicKey, error)
}

type DefaultKeyManager struct {
	repo   port.CryptoKeyRepository
	config *config.Config

	mu          sync.RWMutex
	cachedKeys  map[string]*rsa.PrivateKey
	cachedKIDs  map[string]string
	cachedCerts map[string]*x509.Certificate

	cacheRefreshTime map[string]time.Time
	cachedDecRing    map[string]*rsa.PrivateKey
	decRingRefresh   time.Time

	// EC signing key cache, keyed by algorithm.
	cachedECKeys   map[string]*ecdsa.PrivateKey
	cachedECKIDs   map[string]string
	ecRefreshTime  map[string]time.Time
	cachedVerRing  map[string]stdcrypto.PublicKey
	verRingRefresh time.Time
	// verRingGen counts local key writes. A ring refresh publishes its snapshot only
	// when no write happened while it was reading, so a snapshot fetched before a
	// write can never be cached as fresh after it.
	verRingGen uint64
}

const (
	RotationActiveTTL  = 30 * 24 * time.Hour
	RotationPendingTTL = 1 * time.Hour
	RotationPassiveTTL = 24 * time.Hour

	keyCacheTTL = 5 * time.Minute
)

// ringKinds are the (use, algorithm) pairs the rotation state machine runs for.
var ringKinds = []struct{ use, alg string }{
	{"sig", AlgRS256},
	{"sig", AlgES256},
	{"enc", AlgRS256},
}

func NewKeyManager(repo port.CryptoKeyRepository, cfg *config.Config) KeyManager {
	return &DefaultKeyManager{
		repo:             repo,
		config:           cfg,
		cachedKeys:       make(map[string]*rsa.PrivateKey),
		cachedKIDs:       make(map[string]string),
		cachedCerts:      make(map[string]*x509.Certificate),
		cacheRefreshTime: make(map[string]time.Time),
		cachedDecRing:    make(map[string]*rsa.PrivateKey),
		cachedECKeys:     make(map[string]*ecdsa.PrivateKey),
		cachedECKIDs:     make(map[string]string),
		ecRefreshTime:    make(map[string]time.Time),
		cachedVerRing:    make(map[string]stdcrypto.PublicKey),
	}
}

// invalidateVerificationRing must be called with km.mu held, after any write to the
// key table, so a key promoted or imported in this process verifies at once.
// loadOrGenerateActiveKey and loadOrGenerateActiveECKey run under km.mu already
// (their callers hold the write lock while refreshing the cache) and call it directly.
func (km *DefaultKeyManager) invalidateVerificationRing() {
	km.verRingRefresh = time.Time{}
	km.verRingGen++
}

// verRingRefreshAttempts bounds how often a refresh re-reads after racing a local key
// write. Key writes are rare (first use, rotation, import), so a second read almost
// always wins; if writes keep racing, the last read is returned uncached.
const verRingRefreshAttempts = 3

func (km *DefaultKeyManager) loadOrGenerateActiveKey(ctx context.Context, use string) (*model.CryptoKey, error) {
	dbKey, err := km.repo.GetActiveKeyByAlgorithm(ctx, use, AlgRS256)
	if err != nil {
		if errors.Is(err, port.ErrKeyNotFound) {
			logger.Log.Info("No active key found for use '" + use + "' in DB. Initializing...")
		} else {
			return nil, fmt.Errorf("failed to query active key from repository: %w", err)
		}
	} else if dbKey != nil {
		return dbKey, nil
	}

	var newKey *rsa.PrivateKey
	var keySource string

	if km.config.RSAPrivateKeyBase64 != "" {
		parsedKey, err := parseBase64PEM(km.config.RSAPrivateKeyBase64)
		if err == nil {
			logger.Log.Info("Successfully loaded Seed Key from environment variable for use " + use)
			newKey = parsedKey
			keySource = "seeded"
		} else {
			logger.Log.Warn("Failed to parse provided APP_PRIVATE_KEY_BASE64, falling back to random generation", zap.Error(err))
		}
	}

	if newKey == nil {
		logger.Log.Info("Generating and caching a new High-Assurance (4096-bit) random stable key pair for use '" + use + "'...")
		generatedKey, err := rsa.GenerateKey(rand.Reader, 4096)
		if err != nil {
			return nil, fmt.Errorf("failed to generate random 4096-bit RSA key: %w", err)
		}
		newKey = generatedKey
		keySource = "random_4096"
	}

	newCryptoKey, err := km.buildRSAKeyRecord(use, model.KeyStateActive, newKey)
	if err != nil {
		return nil, err
	}

	if err := km.repo.Save(ctx, newCryptoKey); err != nil {
		return nil, fmt.Errorf("failed to save %s key to repository: %w", keySource, err)
	}
	km.invalidateVerificationRing() // caller holds km.mu

	logger.Log.Info("Saved newly initialized key to database", zap.String("source", keySource), zap.String("use", use), zap.String("kid", newCryptoKey.ID))
	return newCryptoKey, nil
}

// loadOrGenerateActiveECKey is the ES256 counterpart of loadOrGenerateActiveKey: the
// ACTIVE P-256 key of the given use, seeded from APP_EC_PRIVATE_KEY_BASE64 when set
// and parseable, otherwise generated.
func (km *DefaultKeyManager) loadOrGenerateActiveECKey(ctx context.Context, use string) (*model.CryptoKey, error) {
	dbKey, err := km.repo.GetActiveKeyByAlgorithm(ctx, use, AlgES256)
	if err != nil {
		if !errors.Is(err, port.ErrKeyNotFound) {
			return nil, fmt.Errorf("failed to query active EC key from repository: %w", err)
		}
		logger.Log.Info("No active ES256 key found for use '" + use + "' in DB. Initializing...")
	} else if dbKey != nil {
		return dbKey, nil
	}

	var newKey *ecdsa.PrivateKey
	keySource := "random_p256"

	if km.config.ECPrivateKeyBase64 != "" {
		parsedKey, err := parseBase64ECPEM(km.config.ECPrivateKeyBase64)
		if err == nil {
			logger.Log.Info("Successfully loaded EC seed key from environment variable for use " + use)
			newKey = parsedKey
			keySource = "seeded"
		} else {
			logger.Log.Warn("Failed to parse provided APP_EC_PRIVATE_KEY_BASE64, falling back to random generation", zap.Error(err))
		}
	}

	if newKey == nil {
		generatedKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("failed to generate P-256 key: %w", err)
		}
		newKey = generatedKey
	}

	newCryptoKey, err := km.buildECKeyRecord(use, model.KeyStateActive, newKey)
	if err != nil {
		return nil, err
	}
	if err := km.repo.Save(ctx, newCryptoKey); err != nil {
		return nil, fmt.Errorf("failed to save %s EC key to repository: %w", keySource, err)
	}
	km.invalidateVerificationRing() // caller holds km.mu

	logger.Log.Info("Saved newly initialized EC key to database", zap.String("source", keySource), zap.String("use", use), zap.String("kid", newCryptoKey.ID))
	return newCryptoKey, nil
}

func (km *DefaultKeyManager) GetActivePrivateKey(ctx context.Context, use string) (*rsa.PrivateKey, string, error) {
	km.mu.RLock()
	cachedKey, keyExists := km.cachedKeys[use]
	cachedKID, kidExists := km.cachedKIDs[use]
	lastRefresh := km.cacheRefreshTime[use]
	km.mu.RUnlock()

	if keyExists && kidExists && time.Since(lastRefresh) < keyCacheTTL {
		return cachedKey, cachedKID, nil
	}

	km.mu.Lock()
	defer km.mu.Unlock()

	if time.Since(km.cacheRefreshTime[use]) < keyCacheTTL {
		return km.cachedKeys[use], km.cachedKIDs[use], nil
	}

	dbKey, err := km.loadOrGenerateActiveKey(ctx, use)
	if err != nil {
		if keyExists {
			logger.Log.Warn("Failed to fetch active key from DB, falling back to stale cache for use "+use, zap.Error(err))
			return cachedKey, cachedKID, nil
		}
		return nil, "", err
	}

	privKey, err := km.decryptRSAKey(dbKey)
	if err != nil {
		return nil, "", err
	}

	km.cachedKeys[use] = privKey
	km.cachedKIDs[use] = dbKey.ID
	delete(km.cachedCerts, use)
	km.cacheRefreshTime[use] = time.Now()

	logger.Log.Info("Refreshed active " + use + " key in memory cache from database")
	return privKey, dbKey.ID, nil
}

// getActiveECKey is GetActivePrivateKey for the ES256 kind of use "sig".
func (km *DefaultKeyManager) getActiveECKey(ctx context.Context, use string) (*ecdsa.PrivateKey, string, error) {
	km.mu.RLock()
	cachedKey, keyExists := km.cachedECKeys[use]
	cachedKID := km.cachedECKIDs[use]
	lastRefresh := km.ecRefreshTime[use]
	km.mu.RUnlock()

	if keyExists && time.Since(lastRefresh) < keyCacheTTL {
		return cachedKey, cachedKID, nil
	}

	km.mu.Lock()
	defer km.mu.Unlock()

	if k, ok := km.cachedECKeys[use]; ok && time.Since(km.ecRefreshTime[use]) < keyCacheTTL {
		return k, km.cachedECKIDs[use], nil
	}

	dbKey, err := km.loadOrGenerateActiveECKey(ctx, use)
	if err != nil {
		if keyExists {
			logger.Log.Warn("Failed to fetch active EC key from DB, falling back to stale cache for use "+use, zap.Error(err))
			return cachedKey, cachedKID, nil
		}
		return nil, "", err
	}

	privKey, err := km.decryptECKey(dbKey)
	if err != nil {
		return nil, "", err
	}

	km.cachedECKeys[use] = privKey
	km.cachedECKIDs[use] = dbKey.ID
	km.ecRefreshTime[use] = time.Now()

	logger.Log.Info("Refreshed active " + use + " ES256 key in memory cache from database")
	return privKey, dbKey.ID, nil
}

func (km *DefaultKeyManager) GetActiveSigner(ctx context.Context, alg string) (stdcrypto.Signer, string, error) {
	switch alg {
	case AlgRS256:
		key, kid, err := km.GetActivePrivateKey(ctx, "sig")
		if err != nil {
			return nil, "", err
		}
		return key, kid, nil
	case AlgES256:
		key, kid, err := km.getActiveECKey(ctx, "sig")
		if err != nil {
			return nil, "", err
		}
		return key, kid, nil
	default:
		return nil, "", fmt.Errorf("unsupported signing algorithm %q", alg)
	}
}

func (km *DefaultKeyManager) GetVerificationKeys(ctx context.Context) (map[string]stdcrypto.PublicKey, error) {
	km.mu.RLock()
	ring, lastRefresh := km.cachedVerRing, km.verRingRefresh
	km.mu.RUnlock()

	if len(ring) > 0 && time.Since(lastRefresh) < keyCacheTTL {
		return ring, nil
	}

	var fresh map[string]stdcrypto.PublicKey
	for attempt := 0; attempt < verRingRefreshAttempts; attempt++ {
		km.mu.RLock()
		gen := km.verRingGen
		km.mu.RUnlock()

		loaded, err := km.loadVerificationRing(ctx)
		if err != nil {
			return nil, err
		}
		fresh = loaded

		km.mu.Lock()
		if km.verRingGen == gen {
			km.cachedVerRing = fresh
			km.verRingRefresh = time.Now()
			km.mu.Unlock()
			return fresh, nil
		}
		km.mu.Unlock()
		// A local key write invalidated the ring while this read was in flight; the
		// snapshot may predate it. Read again rather than caching it.
	}

	return fresh, nil
}

func (km *DefaultKeyManager) loadVerificationRing(ctx context.Context) (map[string]stdcrypto.PublicKey, error) {
	states := []model.KeyState{model.KeyStatePending, model.KeyStateActive, model.KeyStatePassive}
	dbKeys, err := km.repo.GetKeysByStates(ctx, "sig", states)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve signing keys for verification: %w", err)
	}

	ring := make(map[string]stdcrypto.PublicKey, len(dbKeys))
	for _, dbKey := range dbKeys {
		signer, err := km.decryptSigner(dbKey)
		if err != nil {
			logger.Log.Warn("Skipping unreadable signing key in verification ring", zap.String("kid", dbKey.ID), zap.Error(err))
			continue
		}
		ring[dbKey.ID] = signer.Public()
	}
	return ring, nil
}

func (km *DefaultKeyManager) GetDecryptionKeys(ctx context.Context) (map[string]*rsa.PrivateKey, error) {
	km.mu.RLock()
	lastRefresh := km.decRingRefresh
	ringCount := len(km.cachedDecRing)
	km.mu.RUnlock()

	if ringCount > 0 && time.Since(lastRefresh) < keyCacheTTL {
		km.mu.RLock()
		defer km.mu.RUnlock()
		return km.cachedDecRing, nil
	}

	states := []model.KeyState{model.KeyStateActive, model.KeyStatePassive}
	dbKeys, err := km.repo.GetKeysByStates(ctx, "enc", states)
	if err != nil {
		return nil, err
	}

	if len(dbKeys) == 0 {
		return nil, errors.New("no active or passive decryption keys available in the ring")
	}

	decryptionRing := make(map[string]*rsa.PrivateKey)
	for _, key := range dbKeys {
		privKey, err := km.decryptRSAKey(key)
		if err != nil {
			logger.Log.Warn("Failed to decrypt key data for kid " + key.ID + ", skipping...")
			continue
		}
		decryptionRing[key.ID] = privKey
	}

	km.mu.Lock()
	km.cachedDecRing = decryptionRing
	km.decRingRefresh = time.Now()
	km.mu.Unlock()

	return decryptionRing, nil
}

func (km *DefaultKeyManager) GetPublicJWKS(ctx context.Context) (*jose.JSONWebKeySet, error) {
	jwks := &jose.JSONWebKeySet{Keys: make([]jose.JSONWebKey, 0)}
	states := []model.KeyState{model.KeyStatePending, model.KeyStateActive, model.KeyStatePassive}

	sigKeys, err := km.repo.GetKeysByStates(ctx, "sig", states)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve signature keys for JWKS: %w", err)
	}

	encKeys, err := km.repo.GetKeysByStates(ctx, "enc", states)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve encryption keys for JWKS: %w", err)
	}

	allKeys := append(sigKeys, encKeys...)

	for _, dbKey := range allKeys {
		signer, err := km.decryptSigner(dbKey)
		if err != nil {
			continue
		}

		jwks.Keys = append(jwks.Keys, jose.JSONWebKey{
			Key:       signer.Public(),
			KeyID:     dbKey.ID,
			Algorithm: dbKey.Algorithm,
			Use:       dbKey.Use,
		})
	}

	return jwks, nil
}

// decryptSigner decrypts a stored key of either kind. RSA keys are PKCS#1, EC keys
// PKCS#8; the stored algorithm decides, with PKCS#8 as the fallback for RSA so a
// seeded PKCS#8 RSA key is read as well.
func (km *DefaultKeyManager) decryptSigner(dbKey *model.CryptoKey) (stdcrypto.Signer, error) {
	if dbKey.Algorithm == AlgES256 {
		return km.decryptECKey(dbKey)
	}
	return km.decryptRSAKey(dbKey)
}

func (km *DefaultKeyManager) decryptRSAKey(dbKey *model.CryptoKey) (*rsa.PrivateKey, error) {
	decryptedBytes, err := crypto.DecryptAES(string(dbKey.KeyData), []byte(km.config.AppSecret))
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt AES key data: %w", err)
	}
	privKey, err := x509.ParsePKCS1PrivateKey(decryptedBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse RSA private key: %w", err)
	}
	return privKey, nil
}

func (km *DefaultKeyManager) decryptECKey(dbKey *model.CryptoKey) (*ecdsa.PrivateKey, error) {
	decryptedBytes, err := crypto.DecryptAES(string(dbKey.KeyData), []byte(km.config.AppSecret))
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt AES key data: %w", err)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(decryptedBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse EC private key: %w", err)
	}
	ecKey, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || ecKey.Curve != elliptic.P256() {
		return nil, errors.New("stored ES256 key is not an EC P-256 private key")
	}
	return ecKey, nil
}

func parseBase64PEM(b64 string) (*rsa.PrivateKey, error) {
	pemBytes, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("failed to decode base64: %w", err)
	}

	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("failed to decode PEM block from decoded base64 string")
	}

	privKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err == nil {
		return privKey, nil
	}

	parsedKey, errPKCS8 := x509.ParsePKCS8PrivateKey(block.Bytes)
	if errPKCS8 != nil {
		return nil, fmt.Errorf("failed parsing as PKCS#1 (%v) and PKCS#8 (%v)", err, errPKCS8)
	}

	rsaPrivKey, ok := parsedKey.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("parsed PKCS#8 key is not a valid RSA private key")
	}

	return rsaPrivKey, nil
}

// parseBase64ECPEM reads a base64-encoded PEM holding a PKCS#8 (or SEC 1) EC P-256
// private key.
func parseBase64ECPEM(b64 string) (*ecdsa.PrivateKey, error) {
	pemBytes, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("failed to decode base64: %w", err)
	}

	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("failed to decode PEM block from decoded base64 string")
	}

	var ecKey *ecdsa.PrivateKey
	if parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		k, ok := parsed.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("parsed PKCS#8 key is not an EC private key")
		}
		ecKey = k
	} else if sec1, errSEC1 := x509.ParseECPrivateKey(block.Bytes); errSEC1 == nil {
		ecKey = sec1
	} else {
		return nil, fmt.Errorf("failed parsing as PKCS#8 (%v) and SEC 1 (%v)", err, errSEC1)
	}

	if ecKey.Curve != elliptic.P256() {
		return nil, errors.New("EC seed key must use curve P-256 for ES256")
	}
	return ecKey, nil
}

func (km *DefaultKeyManager) GetActiveKeys(ctx context.Context, use string) (*rsa.PrivateKey, *x509.Certificate, string, error) {
	privKey, kid, err := km.GetActivePrivateKey(ctx, use)
	if err != nil {
		return nil, nil, "", err
	}

	km.mu.RLock()
	cachedCert, certExists := km.cachedCerts[use]
	lastRefresh := km.cacheRefreshTime[use]
	km.mu.RUnlock()

	if certExists && cachedCert != nil && time.Since(lastRefresh) < keyCacheTTL {
		return privKey, cachedCert, kid, nil
	}

	dbKey, err := km.repo.GetActiveKeyByAlgorithm(ctx, use, AlgRS256)
	if err != nil {
		return privKey, nil, kid, nil
	}

	var cert *x509.Certificate
	if dbKey.CertData != "" {
		block, _ := pem.Decode([]byte(dbKey.CertData))
		if block != nil {
			cert, _ = x509.ParseCertificate(block.Bytes)
		}
	}

	if cert != nil {
		km.mu.Lock()
		km.cachedCerts[use] = cert
		km.mu.Unlock()
	}

	return privKey, cert, kid, nil
}

func (km *DefaultKeyManager) RotateKeys(ctx context.Context) error {
	if !km.config.AutoKeyRotationEnabled {
		logger.Log.Info("AutoKeyRotation is DISABLED by policy. Skipping automatic key rotation. Administrators must inject CA-signed keys manually.")
		return nil
	}

	for _, kind := range ringKinds {
		if err := km.processRotationForUse(ctx, kind.use, kind.alg); err != nil {
			logger.Log.Error("Failed to rotate keys", zap.String("use", kind.use), zap.String("alg", kind.alg), zap.Error(err))
			continue
		}
	}
	return nil
}

func (km *DefaultKeyManager) ImportKey(ctx context.Context, use string, privKey *rsa.PrivateKey, certPEM []byte) (*model.CryptoKey, error) {
	logger.Log.Info("Starting manual key import for use '" + use + "'...")

	activeKey, err := km.repo.GetActiveKeyByAlgorithm(ctx, use, AlgRS256)
	if err == nil && activeKey != nil {
		activeKey.State = model.KeyStatePassive
		km.repo.Save(ctx, activeKey)
		logger.Log.Info("Demoted existing ACTIVE key (" + activeKey.ID + ") to PASSIVE during manual import.")
	}

	newCryptoKey, err := km.buildRSAKeyRecord(use, model.KeyStateActive, privKey)
	if err != nil {
		return nil, fmt.Errorf("failed to prepare imported key: %w", err)
	}
	newCryptoKey.CertData = string(certPEM)

	if err := km.repo.Save(ctx, newCryptoKey); err != nil {
		return nil, fmt.Errorf("failed to save imported key: %w", err)
	}

	km.mu.Lock()
	km.cacheRefreshTime[use] = time.Time{}
	delete(km.cachedCerts, use) // Guarantee full eviction of stale certs upon new import
	km.invalidateVerificationRing()
	km.mu.Unlock()

	logger.Log.Info("Successfully imported and activated CA-signed key for use '" + use + "' (KID: " + newCryptoKey.ID + ")")
	return newCryptoKey, nil
}

func (km *DefaultKeyManager) processRotationForUse(ctx context.Context, use, alg string) error {
	now := time.Now()
	allStates := []model.KeyState{model.KeyStatePending, model.KeyStateActive, model.KeyStatePassive}
	keys, err := km.repo.GetKeysByStatesAndAlgorithm(ctx, use, alg, allStates)
	if err != nil {
		return err
	}

	var activeKey *model.CryptoKey
	var pendingKey *model.CryptoKey
	var passiveKeys []*model.CryptoKey

	for _, k := range keys {
		switch k.State {
		case model.KeyStateActive:
			activeKey = k
		case model.KeyStatePending:
			pendingKey = k
		case model.KeyStatePassive:
			passiveKeys = append(passiveKeys, k)
		}
	}

	for _, pk := range passiveKeys {
		age := now.Sub(pk.CreatedAt)
		if age > (RotationActiveTTL + RotationPassiveTTL) {
			logger.Log.Info("Destroying expired PASSIVE key: " + pk.ID + " (use: " + use + ", alg: " + alg + ")")
			km.repo.DeleteKey(ctx, pk.ID)
			km.mu.Lock()
			km.invalidateVerificationRing()
			km.mu.Unlock()
		}
	}

	if pendingKey != nil {
		if now.Sub(pendingKey.CreatedAt) > RotationPendingTTL {
			logger.Log.Info("Promoting PENDING key to ACTIVE: " + pendingKey.ID)

			if activeKey != nil {
				activeKey.State = model.KeyStatePassive
				km.repo.Save(ctx, activeKey)
				logger.Log.Info("Demoted old ACTIVE key to PASSIVE: " + activeKey.ID)
			}

			pendingKey.State = model.KeyStateActive
			km.repo.Save(ctx, pendingKey)

			km.mu.Lock()
			if alg == AlgES256 {
				km.ecRefreshTime[use] = time.Time{}
			} else {
				km.cacheRefreshTime[use] = time.Time{}
				delete(km.cachedCerts, use) // Evict cache to force consistent pair reload
			}
			km.invalidateVerificationRing()
			km.mu.Unlock()

			return nil
		}
	}

	if activeKey != nil && pendingKey == nil {
		if now.Sub(activeKey.CreatedAt) > RotationActiveTTL {
			logger.Log.Info("ACTIVE key " + activeKey.ID + " is nearing expiration. Generating new PENDING key...")
			_, err := km.generateKeyInternal(ctx, use, alg, model.KeyStatePending)
			if err != nil {
				return fmt.Errorf("failed to generate pending key: %w", err)
			}
		}
	}

	return nil
}

func (km *DefaultKeyManager) generateKeyInternal(ctx context.Context, use, alg string, state model.KeyState) (*model.CryptoKey, error) {
	var record *model.CryptoKey
	switch alg {
	case AlgRS256:
		newKey, err := rsa.GenerateKey(rand.Reader, 4096)
		if err != nil {
			return nil, fmt.Errorf("failed to generate RSA key: %w", err)
		}
		record, err = km.buildRSAKeyRecord(use, state, newKey)
		if err != nil {
			return nil, err
		}
	case AlgES256:
		newKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("failed to generate P-256 key: %w", err)
		}
		record, err = km.buildECKeyRecord(use, state, newKey)
		if err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unsupported signing algorithm %q", alg)
	}

	if err := km.repo.Save(ctx, record); err != nil {
		return nil, err
	}
	km.mu.Lock()
	km.invalidateVerificationRing()
	km.mu.Unlock()

	return record, nil
}

// buildRSAKeyRecord wraps an RSA private key as a stored CryptoKey: PKCS#1,
// AES-encrypted with APP_SECRET, self-signed certificate, kid `<use>-<sha256(pub)[:8]>`.
func (km *DefaultKeyManager) buildRSAKeyRecord(use string, state model.KeyState, key *rsa.PrivateKey) (*model.CryptoKey, error) {
	pemCert, err := selfSignedCertPEM(use, &key.PublicKey, key, x509.KeyUsageKeyEncipherment|x509.KeyUsageDigitalSignature)
	if err != nil {
		return nil, err
	}
	encryptedData, err := crypto.EncryptAES(x509.MarshalPKCS1PrivateKey(key), []byte(km.config.AppSecret))
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt private key: %w", err)
	}
	kid, err := kidFor(use, &key.PublicKey)
	if err != nil {
		return nil, err
	}
	return &model.CryptoKey{
		ID:        kid,
		Use:       use,
		State:     state,
		Algorithm: AlgRS256,
		KeyData:   []byte(encryptedData),
		CertData:  pemCert,
	}, nil
}

// buildECKeyRecord is buildRSAKeyRecord for an EC P-256 key: PKCS#8, same encryption,
// same kid shape, algorithm ES256.
func (km *DefaultKeyManager) buildECKeyRecord(use string, state model.KeyState, key *ecdsa.PrivateKey) (*model.CryptoKey, error) {
	if key.Curve != elliptic.P256() {
		return nil, errors.New("ES256 requires an EC P-256 key")
	}
	pemCert, err := selfSignedCertPEM(use, &key.PublicKey, key, x509.KeyUsageDigitalSignature)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal EC private key: %w", err)
	}
	encryptedData, err := crypto.EncryptAES(der, []byte(km.config.AppSecret))
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt EC private key: %w", err)
	}
	kid, err := kidFor(use, &key.PublicKey)
	if err != nil {
		return nil, err
	}
	return &model.CryptoKey{
		ID:        kid,
		Use:       use,
		State:     state,
		Algorithm: AlgES256,
		KeyData:   []byte(encryptedData),
		CertData:  pemCert,
	}, nil
}

func selfSignedCertPEM(use string, pub stdcrypto.PublicKey, priv stdcrypto.Signer, usage x509.KeyUsage) (string, error) {
	template := x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "Shyntr Global Identity - " + use},
		NotBefore:             time.Now().Add(-1 * time.Minute),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour * 10),
		KeyUsage:              usage,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	certBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, pub, priv)
	if err != nil {
		return "", fmt.Errorf("failed to create certificate: %w", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certBytes})), nil
}

// kidFor derives the JWKS kid of a public key: `<use>-<sha256(SPKI)[:8]>`.
func kidFor(use string, pub stdcrypto.PublicKey) (string, error) {
	pubKeyBytes, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("failed to marshal public key for KID generation: %w", err)
	}
	hash := sha256.Sum256(pubKeyBytes)
	return fmt.Sprintf("%s-%x", use, hash[:4]), nil
}
