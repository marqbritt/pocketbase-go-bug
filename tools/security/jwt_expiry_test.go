package security_test

import (
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/pocketbase/pocketbase/tools/security"
)

func TestTokenExpiryNumericDateUnit(t *testing.T) {
	const key = "test-signing-key"

	tok, err := security.NewJWT(jwt.MapClaims{"sub": "u1"}, key, 1*time.Second)
	if err != nil {
		t.Fatalf("NewJWT failed: %v", err)
	}

	
	time.Sleep(2 * time.Second)

	
	if _, err := security.ParseJWT(tok, key); err == nil {
		t.Fatalf("expected expired token error, got nil")
	}
}
