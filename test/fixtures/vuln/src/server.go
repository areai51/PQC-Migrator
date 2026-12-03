package main
import ("crypto/ecdsa"; "crypto/elliptic"; "crypto/tls")
var cfg = &tls.Config{MinVersion: tls.VersionTLS10, CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}
func k() { ecdsa.GenerateKey(elliptic.P256(), rand.Reader) }
