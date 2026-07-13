package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
)

// JSONWebKey represents a JSON Web Key.
type JSONWebKey struct {
	Key       interface{}
	KeyID     string
	Algorithm string
	Use       string
}

type rawJSONWebKey struct {
	Kty string `json:"kty"`
	Use string `json:"use,omitempty"`
	Alg string `json:"alg,omitempty"`
	Kid string `json:"kid,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
	K   string `json:"k,omitempty"`
}

type rsaKeyThumbprint struct {
	E   string `json:"e"`
	Kty string `json:"kty"`
	N   string `json:"n"`
}

type ecKeyThumbprint struct {
	Crv string `json:"crv"`
	Kty string `json:"kty"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type symmetricKeyThumbprint struct {
	K   string `json:"k"`
	Kty string `json:"kty"`
}

type okpKeyThumbprint struct {
	Crv string `json:"crv"`
	Kty string `json:"kty"`
	X   string `json:"x"`
}

// UnmarshalJSON parses a JSONWebKey from JSON.
func (key *JSONWebKey) UnmarshalJSON(data []byte) error {
	var raw rawJSONWebKey
	err := json.Unmarshal(data, &raw)
	if err != nil {
		return err
	}

	key.KeyID = raw.Kid
	key.Algorithm = raw.Alg
	key.Use = raw.Use

	switch raw.Kty {
	case "RSA":
		if raw.N == "" || raw.E == "" {
			return errors.New("invalid RSA key: missing n or e")
		}
		nBytes, err := base64.RawURLEncoding.DecodeString(raw.N)
		if err != nil {
			return err
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(raw.E)
		if err != nil {
			return err
		}

		var e int
		for _, b := range eBytes {
			e = (e << 8) | int(b)
		}

		n := new(big.Int).SetBytes(nBytes)
		key.Key = &rsa.PublicKey{
			N: n,
			E: e,
		}
	case "EC":
		if raw.Crv == "" || raw.X == "" || raw.Y == "" {
			return errors.New("invalid EC key: missing crv, x, or y")
		}
		var curve elliptic.Curve
		switch raw.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return fmt.Errorf("unsupported curve: %s", raw.Crv)
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(raw.X)
		if err != nil {
			return err
		}
		yBytes, err := base64.RawURLEncoding.DecodeString(raw.Y)
		if err != nil {
			return err
		}
		key.Key = &ecdsa.PublicKey{
			Curve: curve,
			X:     new(big.Int).SetBytes(xBytes),
			Y:     new(big.Int).SetBytes(yBytes),
		}
	case "oct":
		if raw.K == "" {
			return errors.New("invalid symmetric key: missing k")
		}
		kBytes, err := base64.RawURLEncoding.DecodeString(raw.K)
		if err != nil {
			return err
		}
		key.Key = kBytes
	case "OKP":
		if raw.Crv != "Ed25519" {
			return fmt.Errorf("unsupported OKP curve: %s", raw.Crv)
		}
		if raw.X == "" {
			return errors.New("invalid OKP key: missing x")
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(raw.X)
		if err != nil {
			return err
		}
		key.Key = ed25519.PublicKey(xBytes)
	default:
		return fmt.Errorf("unsupported key type: %s", raw.Kty)
	}

	return nil
}

// Thumbprint computes the JWK Thumbprint of a key using the indicated hash algorithm.
func (key JSONWebKey) Thumbprint(hash crypto.Hash) []byte {
	var input []byte

	switch k := key.Key.(type) {
	case *rsa.PublicKey:
		input = rsaThumbprintInput(k)
	case *ecdsa.PublicKey:
		input = ecThumbprintInput(k)
	case []byte:
		input = symmetricThumbprintInput(k)
	case ed25519.PublicKey:
		input = edThumbprintInput(k)
	default:
		return nil
	}

	if input == nil {
		return nil
	}

	h := hash.New()
	h.Write(input)
	return h.Sum(nil)
}

func rsaThumbprintInput(k *rsa.PublicKey) []byte {
	t := rsaKeyThumbprint{
		E:   base64.RawURLEncoding.EncodeToString(intToBytes(k.E)),
		Kty: "RSA",
		N:   base64.RawURLEncoding.EncodeToString(k.N.Bytes()),
	}
	b, _ := json.Marshal(t)
	return b
}

func ecThumbprintInput(k *ecdsa.PublicKey) []byte {
	crv, size, err := ecCurveNameAndSize(k.Curve)
	if err != nil {
		return nil
	}
	t := ecKeyThumbprint{
		Crv: crv,
		Kty: "EC",
		X:   base64.RawURLEncoding.EncodeToString(bigIntToBytes(k.X, size)),
		Y:   base64.RawURLEncoding.EncodeToString(bigIntToBytes(k.Y, size)),
	}
	b, _ := json.Marshal(t)
	return b
}

func symmetricThumbprintInput(k []byte) []byte {
	t := symmetricKeyThumbprint{
		K:   base64.RawURLEncoding.EncodeToString(k),
		Kty: "oct",
	}
	b, _ := json.Marshal(t)
	return b
}

func edThumbprintInput(k ed25519.PublicKey) []byte {
	t := okpKeyThumbprint{
		Crv: "Ed25519",
		Kty: "OKP",
		X:   base64.RawURLEncoding.EncodeToString(k),
	}
	b, _ := json.Marshal(t)
	return b
}

func intToBytes(i int) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, uint64(i))
	for len(b) > 0 && b[0] == 0 {
		b = b[1:]
	}
	if len(b) == 0 {
		b = []byte{0}
	}
	return b
}

func bigIntToBytes(n *big.Int, size int) []byte {
	b := n.Bytes()
	if len(b) >= size {
		return b
	}
	padded := make([]byte, size)
	copy(padded[size-len(b):], b)
	return padded
}

func ecCurveNameAndSize(curve elliptic.Curve) (string, int, error) {
	switch curve.Params().Name {
	case "P-256":
		return "P-256", 32, nil
	case "P-384":
		return "P-384", 48, nil
	case "P-521":
		return "P-521", 66, nil
	default:
		return "", 0, fmt.Errorf("unsupported curve: %s", curve.Params().Name)
	}
}
