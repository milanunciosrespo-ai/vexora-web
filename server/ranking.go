package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"os"
	"sort"
	"strings"
)

type rankAccount struct {
	Key   string     `json:"key"`
	Name  string     `json:"name"`
	Color string     `json:"color"`
	Times [2]float64 `json:"times"`
}

// loadRankings restores the private ownership hashes and best solo times.
func (s *server) loadRankings() error {
	s.rankings = make(map[string]rankAccount)
	if s.contentFile == "" {
		return nil
	}
	data, err := os.ReadFile(s.contentFile + ".rankings")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err = json.Unmarshal(data, &s.rankings); err != nil {
		return err
	}
	if s.rankings == nil {
		s.rankings = make(map[string]rankAccount)
	}
	return nil
}

// ranking publishes community times, not server-verified competitive scores.
// A per-installation secret prevents another client from renaming an account.
func (s *server) ranking(w http.ResponseWriter, r *http.Request) {
	var input struct {
		ID    string     `json:"player_id"`
		Name  string     `json:"name"`
		Color string     `json:"color"`
		Times [2]float64 `json:"times"`
	}
	if !decode(w, r, &input) {
		return
	}
	key := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	secret, err := hex.DecodeString(key)
	id, idErr := hex.DecodeString(strings.ReplaceAll(input.ID, "-", ""))
	if err != nil || len(secret) != 32 || idErr != nil || len(id) != 16 || len(input.Name) == 0 || len(input.Name) > 64 || strings.ContainsAny(input.Name, "\r\n\t") {
		problem(w, 400, "Perfil incorrecto")
		return
	}
	if input.Color != "Cian" && input.Color != "Verde" && input.Color != "Violeta" {
		problem(w, 400, "Color incorrecto")
		return
	}
	for _, value := range input.Times {
		if math.IsNaN(value) || math.IsInf(value, 0) || value < 0 || value > 86400 {
			problem(w, 400, "Tiempo incorrecto")
			return
		}
	}
	hash := sha256.Sum256(secret)
	encoded := hex.EncodeToString(hash[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	old, exists := s.rankings[input.ID]
	if exists && subtle.ConstantTimeCompare([]byte(old.Key), []byte(encoded)) != 1 {
		problem(w, 401, "Perfil protegido")
		return
	}
	if !exists && len(s.rankings) >= 10000 {
		problem(w, 503, "Ranking lleno")
		return
	}
	current := old
	current.Key, current.Name, current.Color = encoded, input.Name, input.Color
	for level, value := range input.Times {
		if value > 0 && (current.Times[level] == 0 || value < current.Times[level]) {
			current.Times[level] = value
		}
	}
	if current != old {
		s.rankings[input.ID] = current
		if s.contentFile != "" {
			data, err := json.Marshal(s.rankings)
			if err == nil {
				err = atomicWrite(s.contentFile+".rankings", data)
			}
			if err != nil {
				if exists {
					s.rankings[input.ID] = old
				} else {
					delete(s.rankings, input.ID)
				}
				problem(w, 500, "No se pudo guardar el ranking")
				return
			}
		}
	}
	type entry struct {
		ID    string  `json:"player_id"`
		Name  string  `json:"name"`
		Color string  `json:"color"`
		Time  float64 `json:"time"`
	}
	levels := [2][]entry{make([]entry, 0), make([]entry, 0)}
	for id, player := range s.rankings {
		for level, value := range player.Times {
			if value > 0 {
				levels[level] = append(levels[level], entry{id, player.Name, player.Color, value})
			}
		}
	}
	for level := range levels {
		rows := levels[level]
		sort.Slice(rows, func(i, j int) bool {
			if rows[i].Time == rows[j].Time {
				return rows[i].ID < rows[j].ID
			}
			return rows[i].Time < rows[j].Time
		})
		if len(rows) > 100 {
			levels[level] = rows[:100]
		}
	}
	reply(w, 200, map[string]any{"levels": levels})
}
