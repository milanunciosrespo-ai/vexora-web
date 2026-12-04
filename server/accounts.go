package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/mail"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const accountSessionTTL = 7 * 24 * time.Hour
const reservedAdminEmail = "vdavidc.ooficial@gmail.com"

type accountRecord struct {
	GoogleSub string    `json:"google_sub"`
	Email     string    `json:"email"`
	Name      string    `json:"name"`
	Picture   string    `json:"picture,omitempty"`
	Role      string    `json:"role"`
	CreatedAt time.Time `json:"created_at"`
}

type accountSession struct {
	Email   string
	Expires time.Time
}

type googleClaims struct {
	Issuer        string          `json:"iss"`
	Audience      json.RawMessage `json:"aud"`
	Expires       int64           `json:"exp"`
	IssuedAt      int64           `json:"iat"`
	Subject       string          `json:"sub"`
	Email         string          `json:"email"`
	EmailVerified bool            `json:"email_verified"`
	Name          string          `json:"name"`
	Picture       string          `json:"picture"`
}

type googleJWKSet struct {
	Keys []struct {
		KeyID string `json:"kid"`
		Type  string `json:"kty"`
		Use   string `json:"use"`
		Alg   string `json:"alg"`
		N     string `json:"n"`
		E     string `json:"e"`
	} `json:"keys"`
}

var googleKeysMu sync.Mutex
var googleKeys map[string]*rsa.PublicKey
var googleKeysExpiry time.Time

func (s *server) loadAccounts() error {
	b, err := os.ReadFile(s.accountsFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, &s.accounts); err != nil {
		return err
	}
	if s.accounts == nil {
		s.accounts = make(map[string]accountRecord)
	}
	for email, a := range s.accounts {
		if email != strings.ToLower(a.Email) || a.GoogleSub == "" {
			return errors.New("invalid saved account data")
		}
		if email == reservedAdminEmail {
			a.Role = "admin"
		} else {
			a.Role = "user"
		}
		s.accounts[email] = a
	}
	return nil
}

func googleClientID() string {
	return strings.TrimSpace(os.Getenv("VEXORA_GOOGLE_CLIENT_ID"))
}

func googleAudienceMatches(raw json.RawMessage, audience string) bool {
	var single string
	if json.Unmarshal(raw, &single) == nil {
		return single == audience
	}
	var list []string
	if json.Unmarshal(raw, &list) != nil {
		return false
	}
	for _, value := range list {
		if value == audience {
			return true
		}
	}
	return false
}

func googlePublicKey(ctx context.Context, kid string, forceRefresh bool) (*rsa.PublicKey, error) {
	googleKeysMu.Lock()
	defer googleKeysMu.Unlock()
	if !forceRefresh && time.Now().Before(googleKeysExpiry) {
		if key := googleKeys[kid]; key != nil {
			return key, nil
		}
		forceRefresh = true
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.googleapis.com/oauth2/v3/certs", nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 6 * time.Second}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Google key service returned %d", response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 128*1024))
	if err != nil {
		return nil, err
	}
	var set googleJWKSet
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, err
	}
	keys := make(map[string]*rsa.PublicKey, len(set.Keys))
	for _, item := range set.Keys {
		if item.Type != "RSA" || item.Use != "sig" || item.Alg != "RS256" || item.KeyID == "" {
			continue
		}
		modulus, e1 := base64.RawURLEncoding.DecodeString(item.N)
		exponent, e2 := base64.RawURLEncoding.DecodeString(item.E)
		if e1 != nil || e2 != nil || len(exponent) == 0 || len(exponent) > 4 {
			continue
		}
		exp := 0
		for _, value := range exponent {
			exp = exp<<8 | int(value)
		}
		key := &rsa.PublicKey{N: new(big.Int).SetBytes(modulus), E: exp}
		if key.N.BitLen() >= 2048 && exp >= 3 && exp%2 == 1 {
			keys[item.KeyID] = key
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("Google returned no valid signing keys")
	}
	maxAge := 5 * time.Minute
	for _, part := range strings.Split(response.Header.Get("Cache-Control"), ",") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "max-age=") {
			if seconds, err := strconv.Atoi(strings.TrimPrefix(part, "max-age=")); err == nil && seconds >= 0 {
				maxAge = time.Duration(seconds) * time.Second
			}
		}
	}
	googleKeys = keys
	googleKeysExpiry = time.Now().Add(maxAge)
	if key := googleKeys[kid]; key != nil {
		return key, nil
	}
	return nil, errors.New("Google signing key not found")
}

func verifyGoogleCredential(ctx context.Context, token, audience string, now time.Time) (googleClaims, error) {
	var claims googleClaims
	if len(token) > 12000 {
		return claims, errors.New("credential too large")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return claims, errors.New("credential format invalid")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return claims, errors.New("credential header invalid")
	}
	var header struct {
		Algorithm string `json:"alg"`
		KeyID     string `json:"kid"`
	}
	if json.Unmarshal(headerBytes, &header) != nil || header.Algorithm != "RS256" || header.KeyID == "" {
		return claims, errors.New("credential algorithm invalid")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || json.Unmarshal(payloadBytes, &claims) != nil {
		return claims, errors.New("credential claims invalid")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return claims, errors.New("credential signature invalid")
	}
	key, err := googlePublicKey(ctx, header.KeyID, false)
	if err != nil {
		key, err = googlePublicKey(ctx, header.KeyID, true)
	}
	if err != nil {
		return claims, err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature); err != nil {
		return claims, errors.New("credential signature failed")
	}
	if claims.Issuer != "accounts.google.com" && claims.Issuer != "https://accounts.google.com" {
		return claims, errors.New("credential issuer invalid")
	}
	if !googleAudienceMatches(claims.Audience, audience) || claims.Expires <= now.Unix() || claims.IssuedAt > now.Add(2*time.Minute).Unix() {
		return claims, errors.New("credential audience or time invalid")
	}
	if claims.Subject == "" || len(claims.Subject) > 255 || !claims.EmailVerified {
		return claims, errors.New("Google account email is not verified")
	}
	claims.Email = strings.ToLower(strings.TrimSpace(claims.Email))
	address, err := mail.ParseAddress(claims.Email)
	if err != nil || address.Address != claims.Email || len(claims.Email) > 254 {
		return claims, errors.New("Google account email invalid")
	}
	return claims, nil
}

func (s *server) accountConfig(w http.ResponseWriter, _ *http.Request) {
	id := googleClientID()
	reply(w, http.StatusOK, map[string]any{"googleClientId": id, "googleEnabled": id != ""})
}

func (s *server) googleAccount(w http.ResponseWriter, r *http.Request) {
	if !s.authAllowed(r) {
		problem(w, http.StatusTooManyRequests, "Demasiados intentos; espera un minuto")
		return
	}
	id := googleClientID()
	if id == "" {
		problem(w, http.StatusServiceUnavailable, "El acceso con Google todavía no está configurado en VEXORA")
		return
	}
	var input struct {
		Credential    string `json:"credential"`
		TermsAccepted bool   `json:"termsAccepted"`
	}
	if !decode(w, r, &input) {
		return
	}
	if !input.TermsAccepted {
		problem(w, http.StatusBadRequest, "Acepta los términos y la política de privacidad para continuar")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	claims, err := verifyGoogleCredential(ctx, strings.TrimSpace(input.Credential), id, s.now())
	if err != nil {
		problem(w, http.StatusUnauthorized, "No se pudo verificar la cuenta de Google; inténtalo otra vez")
		return
	}
	name := strings.TrimSpace(claims.Name)
	if name == "" {
		name = strings.Split(claims.Email, "@")[0]
	}
	if len([]rune(name)) > 80 {
		name = string([]rune(name)[:80])
	}
	role := "user"
	if claims.Email == reservedAdminEmail {
		role = "admin"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old, exists := s.accounts[claims.Email]
	created := s.now().UTC()
	if exists {
		created = old.CreatedAt
	}
	account := accountRecord{GoogleSub: claims.Subject, Email: claims.Email, Name: name, Picture: claims.Picture, Role: role, CreatedAt: created}
	s.accounts[claims.Email] = account
	if err := s.saveAccountsLocked(); err != nil {
		if exists {
			s.accounts[claims.Email] = old
		} else {
			delete(s.accounts, claims.Email)
		}
		problem(w, http.StatusInternalServerError, "No se pudo guardar la cuenta")
		return
	}
	s.createAccountSessionLocked(w, claims.Email)
}

func (s *server) saveAccountsLocked() error {
	data, err := json.Marshal(s.accounts)
	if err != nil {
		return err
	}
	return atomicWrite(s.accountsFile, data)
}

func (s *server) createAccountSessionLocked(w http.ResponseWriter, email string) {
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil {
		problem(w, http.StatusInternalServerError, "No se pudo abrir la sesión")
		return
	}
	token := hex.EncodeToString(bytes)
	s.accountTokens[token] = accountSession{Email: email, Expires: s.now().Add(accountSessionTTL)}
	a := s.accounts[email]
	reply(w, http.StatusOK, map[string]any{"token": token, "account": publicAccount(a)})
}

func publicAccount(a accountRecord) map[string]any {
	return map[string]any{"email": a.Email, "name": a.Name, "picture": a.Picture, "role": a.Role, "admin": a.Role == "admin"}
}

func (s *server) accountMe(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.accountTokens[token]
	if !ok || token == "" || s.now().After(sess.Expires) {
		delete(s.accountTokens, token)
		problem(w, http.StatusUnauthorized, "Inicia sesión con Google para continuar")
		return
	}
	a, ok := s.accounts[sess.Email]
	if !ok {
		delete(s.accountTokens, token)
		problem(w, http.StatusUnauthorized, "La cuenta ya no está disponible")
		return
	}
	reply(w, http.StatusOK, map[string]any{"account": publicAccount(a)})
}

func (s *server) logoutAccount(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	s.mu.Lock()
	delete(s.accountTokens, token)
	s.mu.Unlock()
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *server) authAllowed(r *http.Request) bool {
	forwarded := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	ip := strings.TrimSpace(forwarded[len(forwarded)-1])
	if ip == "" {
		ip, _, _ = net.SplitHostPort(r.RemoteAddr)
		if ip == "" {
			ip = r.RemoteAddr
		}
	}
	if parsed := net.ParseIP(ip); parsed == nil {
		ip, _, _ = net.SplitHostPort(r.RemoteAddr)
		if ip == "" {
			ip = r.RemoteAddr
		}
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	keep := s.authAttempts[ip][:0]
	for _, t := range s.authAttempts[ip] {
		if now.Sub(t) < time.Minute {
			keep = append(keep, t)
		}
	}
	if len(keep) >= 8 {
		s.authAttempts[ip] = keep
		return false
	}
	s.authAttempts[ip] = append(keep, now)
	return true
}
