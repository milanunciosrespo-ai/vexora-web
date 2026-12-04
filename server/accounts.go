package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/mail"
	"os"
	"strings"
	"time"
)

const passwordRounds = 210000
const accountSessionTTL = 7 * 24 * time.Hour
const reservedAdminEmail = "vdavidc.ooficial@gmail.com"

type accountRecord struct {
	Email string `json:"email"`
	Name string `json:"name"`
	Salt string `json:"salt"`
	PasswordHash string `json:"password_hash"`
	Rounds int `json:"rounds"`
	CreatedAt time.Time `json:"created_at"`
}

type accountSession struct { Email string; Expires time.Time }

func (s *server) loadAccounts() error {
	b, err := os.ReadFile(s.accountsFile)
	if errors.Is(err, os.ErrNotExist) { return nil }
	if err != nil { return err }
	if err := json.Unmarshal(b, &s.accounts); err != nil { return err }
	if s.accounts == nil { s.accounts = make(map[string]accountRecord) }
	for email, a := range s.accounts {
		if email != strings.ToLower(a.Email) || a.Rounds < 100000 || a.Rounds > 1000000 { return errors.New("invalid saved account data") }
		if _, err := hex.DecodeString(a.Salt); err != nil { return errors.New("invalid saved account salt") }
		if _, err := hex.DecodeString(a.PasswordHash); err != nil { return errors.New("invalid saved password hash") }
	}
	return nil
}

func derivePassword(password string, salt []byte, rounds int) []byte {
	// PBKDF2-HMAC-SHA256, one 32-byte block.
	h := hmac.New(sha256.New, []byte(password))
	var blockInput [4]byte
	blockInput[3] = 1
	h.Write(salt); h.Write(blockInput[:])
	u := h.Sum(nil)
	out := append([]byte(nil), u...)
	for i := 1; i < rounds; i++ {
		h.Reset(); h.Write(u); u = h.Sum(nil)
		for j := range out { out[j] ^= u[j] }
	}
	return out
}

func (s *server) authAllowed(r *http.Request) bool {
	forwarded := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	ip := strings.TrimSpace(forwarded[len(forwarded)-1])
	if ip == "" {
		ip, _, _ = net.SplitHostPort(r.RemoteAddr)
		if ip == "" { ip = r.RemoteAddr }
	}
	if parsed := net.ParseIP(ip); parsed == nil {
		ip, _, _ = net.SplitHostPort(r.RemoteAddr)
		if ip == "" { ip = r.RemoteAddr }
	}
	now := s.now()
	s.mu.Lock(); defer s.mu.Unlock()
	keep := s.authAttempts[ip][:0]
	for _, t := range s.authAttempts[ip] { if now.Sub(t) < time.Minute { keep = append(keep, t) } }
	if len(keep) >= 8 { s.authAttempts[ip] = keep; return false }
	s.authAttempts[ip] = append(keep, now)
	return true
}

func (s *server) registerAccount(w http.ResponseWriter, r *http.Request) {
	if !s.authAllowed(r) { problem(w, 429, "Demasiados intentos; espera un minuto"); return }
	var input struct { Email string `json:"email"`; Name string `json:"name"`; Password string `json:"password"` }
	if !decode(w, r, &input) { return }
	input.Email = strings.ToLower(strings.TrimSpace(input.Email))
	input.Name = strings.TrimSpace(input.Name)
	if input.Email == reservedAdminEmail {
		problem(w, 403, "Este correo está reservado para la administración; inicia sesión con Google cuando OAuth esté configurado")
		return
	}
	addr, err := mail.ParseAddress(input.Email)
	if err != nil || addr.Address != input.Email || len(input.Email) > 254 { problem(w, 400, "Correo electrónico no válido"); return }
	if input.Name == "" || len([]rune(input.Name)) > 32 { problem(w, 400, "El nombre debe tener entre 1 y 32 caracteres"); return }
	if len(input.Password) < 10 || len(input.Password) > 128 { problem(w, 400, "La contraseña debe tener entre 10 y 128 caracteres"); return }
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil { problem(w, 500, "No se pudo crear la cuenta"); return }
	record := accountRecord{Email: input.Email, Name: input.Name, Salt: hex.EncodeToString(salt),
		PasswordHash: hex.EncodeToString(derivePassword(input.Password, salt, passwordRounds)), Rounds: passwordRounds, CreatedAt: s.now().UTC()}
	s.mu.Lock(); defer s.mu.Unlock()
	if _, exists := s.accounts[input.Email]; exists { problem(w, 409, "Ya existe una cuenta con ese correo"); return }
	s.accounts[input.Email] = record
	if err := s.saveAccountsLocked(); err != nil { delete(s.accounts, input.Email); problem(w, 500, "No se pudo guardar la cuenta"); return }
	s.createAccountSessionLocked(w, input.Email)
}

func (s *server) loginAccount(w http.ResponseWriter, r *http.Request) {
	if !s.authAllowed(r) { problem(w, 429, "Demasiados intentos; espera un minuto"); return }
	var input struct { Email string `json:"email"`; Password string `json:"password"` }
	if !decode(w, r, &input) { return }
	input.Email = strings.ToLower(strings.TrimSpace(input.Email))
	s.mu.Lock(); defer s.mu.Unlock()
	a, ok := s.accounts[input.Email]
	if !ok { problem(w, 401, "Correo o contraseña incorrectos"); return }
	salt, e1 := hex.DecodeString(a.Salt); expected, e2 := hex.DecodeString(a.PasswordHash)
	if e1 != nil || e2 != nil || subtle.ConstantTimeCompare(derivePassword(input.Password, salt, a.Rounds), expected) != 1 { problem(w, 401, "Correo o contraseña incorrectos"); return }
	s.createAccountSessionLocked(w, input.Email)
}

func (s *server) saveAccountsLocked() error {
	data, err := json.Marshal(s.accounts); if err != nil { return err }
	return atomicWrite(s.accountsFile, data)
}

func (s *server) createAccountSessionLocked(w http.ResponseWriter, email string) {
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil { problem(w, 500, "No se pudo abrir la sesión"); return }
	token := hex.EncodeToString(bytes)
	s.accountTokens[token] = accountSession{Email: email, Expires: s.now().Add(accountSessionTTL)}
	a := s.accounts[email]
	// The emailed admin address never receives elevated rights from password signup.
	admin := false
	reply(w, http.StatusOK, map[string]any{"token": token, "account": map[string]any{"email": a.Email, "name": a.Name, "admin": admin}})
}

func (s *server) accountMe(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	s.mu.Lock(); defer s.mu.Unlock()
	sess, ok := s.accountTokens[token]
	if !ok || token == "" || s.now().After(sess.Expires) { delete(s.accountTokens, token); problem(w, 401, "Inicia sesión para continuar"); return }
	a, ok := s.accounts[sess.Email]
	if !ok { delete(s.accountTokens, token); problem(w, 401, "La cuenta ya no está disponible"); return }
	reply(w, 200, map[string]any{"account": map[string]any{"email": a.Email, "name": a.Name, "admin": false}})
}

func (s *server) logoutAccount(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	s.mu.Lock(); delete(s.accountTokens, token); s.mu.Unlock()
	reply(w, 200, map[string]bool{"ok": true})
}
