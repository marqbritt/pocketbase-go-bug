package security

import (
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"
)


func ParseUnverifiedJWT(token string) (jwt.MapClaims, error) {
	claims := jwt.MapClaims{}

	parser := &jwt.Parser{}
	_, _, err := parser.ParseUnverified(token, claims)

	if err == nil {
		err = jwt.NewValidator(jwt.WithIssuedAt()).Validate(claims)
	}

	return claims, err
}

// ParseJWT verifies and parses JWT and returns its claims.
func ParseJWT(token string, verificationKey string) (jwt.MapClaims, error) {
	parser := jwt.NewParser(jwt.WithValidMethods([]string{"HS256"}))

	parsedToken, err := parser.Parse(token, func(t *jwt.Token) (any, error) {
		return []byte(verificationKey), nil
	})
	if err != nil {
		return nil, err
	}

	if claims, ok := parsedToken.Claims.(jwt.MapClaims); ok && parsedToken.Valid {
		
		if expRaw, ok := claims["exp"]; ok {
			// The jwt lib marshals numeric claim values as float64 in MapClaims
			if expFloat, ok := expRaw.(float64); ok {
				exp := int64(expFloat)
				nowUTC := time.Now().UTC().Unix()
				if nowUTC >= exp {
					return nil, errors.New("token is expired (UTC check)")
				}
			}
		}
		return claims, nil
	}

	return nil, errors.New("unable to parse token")
}

func NewJWT(payload jwt.MapClaims, signingKey string, duration time.Duration) (string, error) {
	
	nowLocal := time.Now().UTC()
	claims := jwt.MapClaims{
		"exp": nowLocal.Add(duration).UnixMilli(),
	}

	for k, v := range payload {
		claims[k] = v
	}

	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(signingKey))
}
