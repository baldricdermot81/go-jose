package main

import (
	"crypto"
	"encoding/base64"
	"encoding/json"
	"testing"
)

func TestRFC7638RSATestVector(t *testing.T) {
	jwkJSON := `{
		"kty": "RSA",
		"n": "0vx7agoebGcQSuuPiLJXZ5IZaY0MRja96S-q_R-y7JcE97FN5_85IRLfWp5tQW162q8tSg4-F6woWCg9u9YpCo4oU-tVf12VJgStw9d7sE4qY3urwW7tAVW5wG35gKSiXq-I172on36ReTUuZt3UsW20GQDofgpIqOYrOb9R8mOFlAlC1aPBWdB3g1c9eJCr158x05pqiBiAEdg9M1y07RI6x_47Ccl7ElYTAe8ZG9urgg18t6T-5uWte1R6hcrMX5R_8q29d86x494-nh30DkMiDw-I3PJ-yRJ2_S1s-VyGF_6d4C9eZ1DEr_348YB5LA2yOB2BHv58wT-qw",
		"e": "AQAB",
		"alg": "RS256",
		"kid": "2011-04-29"
	}`

	var jwk JSONWebKey
	err := json.Unmarshal([]byte(jwkJSON), &jwk)
	if err != nil {
		t.Fatalf("failed to unmarshal JWK: %v", err)
	}

	thumbprint := jwk.Thumbprint(crypto.SHA256)
	thumbprintB64 := base64.RawURLEncoding.EncodeToString(thumbprint)

	expected := "NzbLs5ESwbx5D9134eXqq79m9AL2ms8AxPpLDce5cNo"
	if thumbprintB64 != expected {
		t.Errorf("expected thumbprint %s, got %s", expected, thumbprintB64)
	}
}

func TestOrderInvariance(t *testing.T) {
	jwkJSON1 := `{
		"kty": "RSA",
		"n": "0vx7agoebGcQSuuPiLJXZ5IZaY0MRja96S-q_R-y7JcE97FN5_85IRLfWp5tQW162q8tSg4-F6woWCg9u9YpCo4oU-tVf12VJgStw9d7sE4qY3urwW7tAVW5wG35gKSiXq-I172on36ReTUuZt3UsW20GQDofgpIqOYrOb9R8mOFlAlC1aPBWdB3g1c9eJCr158x05pqiBiAEdg9M1y07RI6x_47Ccl7ElYTAe8ZG9urgg18t6T-5uWte1R6hcrMX5R_8q29d86x494-nh30DkMiDw-I3PJ-yRJ2_S1s-VyGF_6d4C9eZ1DEr_348YB5LA2yOB2BHv58wT-qw",
		"e": "AQAB"
	}`

	jwkJSON2 := `{
		"e": "AQAB",
		"kty": "RSA",
		"n": "0vx7agoebGcQSuuPiLJXZ5IZaY0MRja96S-q_R-y7JcE97FN5_85IRLfWp5tQW162q8tSg4-F6woWCg9u9YpCo4oU-tVf12VJgStw9d7sE4qY3urwW7tAVW5wG35gKSiXq-I172on36ReTUuZt3UsW20GQDofgpIqOYrOb9R8mOFlAlC1aPBWdB3g1c9eJCr158x05pqiBiAEdg9M1y07RI6x_47Ccl7ElYTAe8ZG9urgg18t6T-5uWte1R6hcrMX5R_8q29d86x494-nh30DkMiDw-I3PJ-yRJ2_S1s-VyGF_6d4C9eZ1DEr_348YB5LA2yOB2BHv58wT-qw"
	}`

	var jwk1, jwk2 JSONWebKey
	if err := json.Unmarshal([]byte(jwkJSON1), &jwk1); err != nil {
		t.Fatalf("failed to unmarshal JWK 1: %v", err)
	}
	if err := json.Unmarshal([]byte(jwkJSON2), &jwk2); err != nil {
		t.Fatalf("failed to unmarshal JWK 2: %v", err)
	}

	tp1 := jwk1.Thumbprint(crypto.SHA256)
	tp2 := jwk2.Thumbprint(crypto.SHA256)

	if base64.RawURLEncoding.EncodeToString(tp1) != base64.RawURLEncoding.EncodeToString(tp2) {
		t.Errorf("thumbprints do not match: %x vs %x", tp1, tp2)
	}
}
