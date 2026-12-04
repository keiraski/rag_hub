package retrieval

import (
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
)

func fuseRRF(
	bm25Hits, vecHits, graphHits []candidateHit,
	cfg Config,
	vectorActive bool,
) []fusedHit {
	merged := make(map[string]*fusedHit)
	order := make([]string, 0, len(bm25Hits)+len(vecHits)+len(graphHits))

	addChannel := func(hits []candidateHit, channel string, weight float64) {
		for idx, h := range hits {
			rank := h.Rank
			if rank <= 0 {
				rank = idx + 1
			}
			contrib := weight / (cfg.RRFK + float64(rank))
			existing, ok := merged[h.ChunkID]
			if !ok {
				cp := h
				cp.Channel = channel
				fh := &fusedHit{
					candidateHit: cp,
					Channels:     []string{channel},
					RRFScore:     contrib,
				}
				if channel == "vector" {
					fh.VectorSim = h.ChannelScore
				}
				merged[h.ChunkID] = fh
				order = append(order, h.ChunkID)
				continue
			}
			if !slices.Contains(existing.Channels, channel) {
				existing.Channels = append(existing.Channels, channel)
				existing.RRFScore += contrib
				if channel == "vector" && h.ChannelScore > existing.VectorSim {
					existing.VectorSim = h.ChannelScore
				}
			}
		}
	}

	addChannel(bm25Hits, "bm25", cfg.WeightBM25)
	if vectorActive {
		addChannel(vecHits, "vector", cfg.WeightVector)
	}
	addChannel(graphHits, "graph", cfg.WeightGraph)

	maxPossible := activeRRFDenominator(cfg, vectorActive, len(graphHits) > 0)
	out := make([]fusedHit, 0, len(order))
	for _, id := range order {
		item := merged[id]
		if maxPossible > 0 {
			item.RRFScore = item.RRFScore / maxPossible
		}
		item.Score = float32(item.RRFScore)
		out = append(out, *item)
	}
	return out
}

func activeRRFDenominator(cfg Config, vectorActive, graphHasHits bool) float64 {
	sum := cfg.WeightBM25
	if vectorActive {
		sum += cfg.WeightVector
	}
	if graphHasHits {
		sum += cfg.WeightGraph
	}
	return sum / (cfg.RRFK + 1.0)
}

func rerankHits(hits []fusedHit, query string, topK int, now time.Time) []fusedHit {
	if len(hits) == 0 {
		return nil
	}
	tokens := tokenizeQuery(query)
	for i := range hits {
		base := hits[i].RRFScore
		titleBoost := titleSectionOverlap(tokens, hits[i].DocumentTitle, hits[i].SectionPath) * 0.15 * base
		bodyCov := titleSectionOverlap(tokens, hits[i].ContentText, "")
		bodyBoost := bodyCov * 0.20 * base
		freshBoost := freshnessScore(hits[i].UpdatedAt, now) * 0.05 * base
		multiBoost := float64(max(0, len(hits[i].Channels)-1)) * 0.05 * base
		score := base + titleBoost + bodyBoost + freshBoost + multiBoost
		// Down-weight stray single-token matches on long multi-word queries without strong vector confirmation.
		if len(tokens) >= 4 && hits[i].ContentText != "" && hits[i].VectorSim < 0.65 {
			fullCov := stemOverlap(tokens, hits[i].DocumentTitle+" "+hits[i].SectionPath+" "+hits[i].ContentText)
			if fullCov <= 0.25 {
				score *= 0.20
			}
		}
		hits[i].Score = float32(score)
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Score != hits[j].Score {
			return hits[i].Score > hits[j].Score
		}
		if hits[i].DocumentID != hits[j].DocumentID {
			return hits[i].DocumentID < hits[j].DocumentID
		}
		return hits[i].ChunkID < hits[j].ChunkID
	})
	if topK > 0 && len(hits) > topK {
		hits = hits[:topK]
	}
	return hits
}

func titleSectionOverlap(tokens []string, title, section string) float64 {
	if len(tokens) == 0 {
		return 0
	}
	hay := strings.ToLower(title + " " + section)
	matched := 0
	for _, tok := range tokens {
		if strings.Contains(hay, tok) {
			matched++
		}
	}
	return float64(matched) / float64(len(tokens))
}

func stemOverlap(tokens []string, text string) float64 {
	if len(tokens) == 0 {
		return 0
	}
	hay := strings.ToLower(text)
	matched := 0
	for _, tok := range tokens {
		needle := tok
		runes := []rune(tok)
		if len(runes) >= 5 {
			needle = string(runes[:5])
		}
		if strings.Contains(hay, needle) {
			matched++
		}
	}
	return float64(matched) / float64(len(tokens))
}

func freshnessScore(updatedAt, now time.Time) float64 {
	if updatedAt.IsZero() {
		return 0
	}
	ageDays := now.Sub(updatedAt).Hours() / 24.0
	if ageDays <= 1.0 {
		return 1.0
	}
	if ageDays >= 90.0 {
		return 0.0
	}
	return (90.0 - ageDays) / 89.0
}

func isNoAnswer(hits []fusedHit, threshold float32) (float32, bool) {
	if len(hits) == 0 {
		return 0, true
	}
	top := hits[0].Score
	return top, top < threshold
}

func tokenizeQuery(query string) []string {
	var out []string
	seen := make(map[string]struct{})
	var cur strings.Builder

	flush := func() {
		if cur.Len() == 0 {
			return
		}
		tok := strings.ToLower(cur.String())
		cur.Reset()
		if len([]rune(tok)) < 3 {
			return
		}
		if _, ok := seen[tok]; !ok {
			seen[tok] = struct{}{}
			out = append(out, tok)
		}
	}

	for _, r := range query {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' {
			cur.WriteRune(r)
			continue
		}
		flush()
	}
	flush()
	return out
}
