package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode"
)

type chatMessage struct {
	Author string `json:"author"`
	To     string `json:"to"`
	Text   string `json:"text"`
	Nonce  string `json:"nonce"`
	Name   string `json:"name"`
}

// chat authenticates profile ownership and filters private messages server-side.
func (s *server) chat(w http.ResponseWriter, r *http.Request) {
	var input struct {
		ID    string `json:"player_id"`
		Query string `json:"query"`
		Text  string `json:"text"`
		To    string `json:"to"`
		Nonce string `json:"nonce"`
	}
	if !decode(w, r, &input) {
		return
	}
	secret, err := hex.DecodeString(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	if err != nil || len(secret) != 32 {
		problem(w, 401, "Perfil incorrecto")
		return
	}
	if len(input.Query) > 128 || len(input.Text) > 800 || len(input.Nonce) > 64 || len(input.To) > 36 {
		problem(w, 400, "Texto demasiado largo")
		return
	}
	input.Text = strings.TrimSpace(input.Text)
	for _, c := range input.Text {
		if unicode.IsControl(c) {
			problem(w, 400, "Texto incorrecto")
			return
		}
	}
	hash := sha256.Sum256(secret)
	encoded := hex.EncodeToString(hash[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	account, exists := s.rankings[input.ID]
	if !exists || subtle.ConstantTimeCompare([]byte(account.Key), []byte(encoded)) != 1 {
		problem(w, 401, "Conecta primero tu perfil a TOPS")
		return
	}
	if s.chatSeen == nil {
		s.chatSeen = make(map[string]time.Time)
		s.chatSent = make(map[string]time.Time)
	}
	now := s.now()
	s.chatSeen[input.ID] = now
	if input.Text != "" {
		if input.Nonce == "" {
			problem(w, 400, "Falta identificador de mensaje")
			return
		}
		if input.To != "" {
			if _, ok := s.rankings[input.To]; !ok {
				problem(w, 404, "Jugador no encontrado")
				return
			}
		}
		duplicate := false
		for _, m := range s.messages {
			if m.Author == input.ID && m.Nonce == input.Nonce {
				duplicate = true
				break
			}
		}
		if !duplicate {
			if now.Sub(s.chatSent[input.ID]) < time.Second {
				problem(w, 429, "Espera un segundo")
				return
			}
			s.messages = append(s.messages, chatMessage{input.ID, input.To, input.Text, input.Nonce, account.Name})
			s.chatSent[input.ID] = now
			if len(s.messages) > 200 {
				s.messages = append([]chatMessage(nil), s.messages[len(s.messages)-200:]...)
			}
		}
	}
	visible := make([]chatMessage, 0)
	for _, m := range s.messages {
		if m.To == "" || m.Author == input.ID || m.To == input.ID {
			m.Name = s.rankings[m.Author].Name
			visible = append(visible, m)
		}
	}
	if len(visible) > 40 {
		visible = visible[len(visible)-40:]
	}
	type user struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		Online bool   `json:"online"`
	}
	users := make([]user, 0)
	query := strings.ToLower(strings.TrimSpace(input.Query))
	for id, a := range s.rankings {
		if strings.Contains(strings.ToLower(a.Name), query) {
			users = append(users, user{id, a.Name, now.Sub(s.chatSeen[id]) < 20*time.Second})
		}
	}
	sort.Slice(users, func(i, j int) bool {
		if users[i].Name == users[j].Name {
			return users[i].ID < users[j].ID
		}
		return users[i].Name < users[j].Name
	})
	if len(users) > 20 {
		users = users[:20]
	}
	reply(w, 200, map[string]any{"messages": visible, "users": users, "sent": input.Nonce})
}
