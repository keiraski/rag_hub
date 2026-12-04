package retrieval

import (
	"testing"
	"time"
)

func TestFuseRRF_MultiChannelAndDedupe(t *testing.T) {
	cfg := DefaultConfig()
	now := time.Now().UTC()
	bm25 := []candidateHit{
		{ChunkID: "c1", DocumentID: "d1", DocumentTitle: "Auth", UpdatedAt: now, Rank: 1},
		{ChunkID: "c2", DocumentID: "d2", DocumentTitle: "Other", UpdatedAt: now, Rank: 2},
	}
	vec := []candidateHit{
		{ChunkID: "c1", DocumentID: "d1", DocumentTitle: "Auth", UpdatedAt: now, Rank: 1},
		// Duplicate c1 in vector should not double-count vector channel
		{ChunkID: "c1", DocumentID: "d1", DocumentTitle: "Auth", UpdatedAt: now, Rank: 2},
		{ChunkID: "c3", DocumentID: "d3", DocumentTitle: "GraphOnly", UpdatedAt: now, Rank: 2},
	}
	graph := []candidateHit{
		{ChunkID: "c1", DocumentID: "d1", DocumentTitle: "Auth", UpdatedAt: now, Rank: 1},
	}

	fused := fuseRRF(bm25, vec, graph, cfg, true)
	if len(fused) != 3 {
		t.Fatalf("expected 3 unique chunks, got %d", len(fused))
	}
	if fused[0].ChunkID != "c1" || len(fused[0].Channels) != 3 {
		t.Fatalf("expected c1 with 3 channels, got %+v", fused[0])
	}
	if fused[0].Score < 0.99 || fused[0].Score > 1.01 {
		t.Fatalf("expected top-1 tri-channel hit normalized score ~1.0, got %v", fused[0].Score)
	}
}

func TestFuseRRF_FallbackDenominatorNotPenalized(t *testing.T) {
	cfg := DefaultConfig()
	bm25 := []candidateHit{{ChunkID: "c1", DocumentID: "d1", Rank: 1}}
	fused := fuseRRF(bm25, nil, nil, cfg, false)
	if len(fused) != 1 || fused[0].Score < 0.99 {
		t.Fatalf("expected bm25_graph_fallback top-1 score ~1.0, got %+v", fused)
	}
}

func TestRerankHits_TitleFreshnessAndDeterministicTieBreak(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	hits := []fusedHit{
		{
			candidateHit: candidateHit{
				ChunkID: "c-old", DocumentID: "d2",
				DocumentTitle: "General Notes", SectionPath: "Misc",
				UpdatedAt: now.Add(-120 * 24 * time.Hour),
			},
			Channels: []string{"bm25"}, RRFScore: 0.8,
		},
		{
			candidateHit: candidateHit{
				ChunkID: "c-fresh-title", DocumentID: "d1",
				DocumentTitle: "JWT Rotation Guide", SectionPath: "Security / Tokens",
				UpdatedAt: now.Add(-12 * time.Hour),
			},
			Channels: []string{"bm25", "vector"}, RRFScore: 0.8,
		},
		{
			candidateHit: candidateHit{
				ChunkID: "c-mid", DocumentID: "d3",
				DocumentTitle: "Tokens", SectionPath: "Intro",
				UpdatedAt: now.Add(-45 * 24 * time.Hour),
			},
			Channels: []string{"bm25"}, RRFScore: 0.7,
		},
	}

	ranked := rerankHits(hits, "JWT rotation tokens!", 2, now)
	if len(ranked) != 2 {
		t.Fatalf("expected topK=2 hits, got %d", len(ranked))
	}
	if ranked[0].ChunkID != "c-fresh-title" {
		t.Fatalf("expected title+freshness+multi-channel hit first, got %s", ranked[0].ChunkID)
	}
	if ranked[1].ChunkID != "c-old" {
		t.Fatalf("expected second hit c-old, got %s", ranked[1].ChunkID)
	}

	// Deterministic tie-break when scores match
	tied := []fusedHit{
		{candidateHit: candidateHit{ChunkID: "b", DocumentID: "d2"}, RRFScore: 0.5},
		{candidateHit: candidateHit{ChunkID: "a", DocumentID: "d1"}, RRFScore: 0.5},
	}
	tiedRanked := rerankHits(tied, "unrelated", 5, now)
	if tiedRanked[0].DocumentID != "d1" {
		t.Fatalf("expected deterministic tie-break d1 before d2, got %+v", tiedRanked)
	}
}

func TestIsNoAnswerAndTokenizeQuery(t *testing.T) {
	if score, noAns := isNoAnswer(nil, 0.05); score != 0 || !noAns {
		t.Fatalf("expected empty hits to return noAnswer=true, got score=%v noAns=%v", score, noAns)
	}
	if _, noAns := isNoAnswer([]fusedHit{{Score: 0.03}}, 0.05); !noAns {
		t.Fatalf("expected score below threshold to be noAnswer=true")
	}
	if _, noAns := isNoAnswer([]fusedHit{{Score: 0.12}}, 0.05); noAns {
		t.Fatalf("expected score above threshold to be noAnswer=false")
	}

	tokens := tokenizeQuery("Как настроить OAuth2 / JWT-токены? в Go")
	if len(tokens) != 4 {
		t.Fatalf("expected 4 tokens >=3 runes (excluding short 'в','go'), got %v", tokens)
	}
}
