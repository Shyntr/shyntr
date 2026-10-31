package cli

import "github.com/Shyntr/shyntr/internal/adapters/persistence/models"

// redactedMarker replaces secret material in CLI output. It says that a value is
// set without revealing it, its hash or its ciphertext.
const redactedMarker = "[REDACTED]"

// The get-* commands print stored rows as JSON. These helpers return copies that
// are safe to print: no client secret (plaintext or hash) and no private key ever
// reaches stdout. (get-ldap-connection prints the domain model, whose bind password
// is json:"-".)

// RedactedClient redacts the client secret hash.
func RedactedClient(c models.OAuth2ClientGORM) models.OAuth2ClientGORM {
	if c.Secret != "" {
		c.Secret = redactedMarker
	}
	return c
}

// RedactedOIDCConnection redacts the upstream client secret.
func RedactedOIDCConnection(c models.OIDCConnectionGORM) models.OIDCConnectionGORM {
	if c.ClientSecret != "" {
		c.ClientSecret = redactedMarker
	}
	return c
}

// RedactedSAMLConnection redacts the SP private key.
func RedactedSAMLConnection(c models.SAMLConnectionGORM) models.SAMLConnectionGORM {
	if c.SPPrivateKey != "" {
		c.SPPrivateKey = redactedMarker
	}
	return c
}
