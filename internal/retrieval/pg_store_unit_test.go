package retrieval

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"rag-hub/internal/domain/entity"
)

type fakeRow struct {
	scanFn func(dest ...any) error
}

func (r fakeRow) Scan(dest ...any) error { return r.scanFn(dest...) }

type fakeRows struct {
	data [][]any
	idx  int
	err  error
}

func (r *fakeRows) Next() bool {
	if r.idx >= len(r.data) {
		return false
	}
	r.idx++
	return true
}
func (r *fakeRows) Scan(dest ...any) error {
	row := r.data[r.idx-1]
	for i := range dest {
		switch d := dest[i].(type) {
		case *string:
			*d = row[i].(string)
		case *int:
			*d = row[i].(int)
		case **int:
			*d = row[i].(*int)
		case *[]string:
			*d = row[i].([]string)
		case *time.Time:
			*d = row[i].(time.Time)
		case *float32:
			*d = row[i].(float32)
		default:
			return errors.New("unsupported dest type")
		}
	}
	return nil
}
func (r *fakeRows) Err() error { return r.err }
func (r *fakeRows) Close()     {}

type fakeTx struct {
	execErr   error
	queryRows DBRows
	queryErr  error
	commitErr error
	execSQLs  []string
	rolled    bool
	committed bool
}

func (t *fakeTx) Exec(_ context.Context, sql string, _ ...any) error {
	t.execSQLs = append(t.execSQLs, sql)
	return t.execErr
}
func (t *fakeTx) Query(context.Context, string, ...any) (DBRows, error) {
	return t.queryRows, t.queryErr
}
func (t *fakeTx) Commit(context.Context) error   { t.committed = true; return t.commitErr }
func (t *fakeTx) Rollback(context.Context) error { t.rolled = true; return nil }

type fakeDBPool struct {
	rowFn   func(sql string, args ...any) DBRow
	queryFn func(sql string, args ...any) (DBRows, error)
	tx      *fakeTx
	txErr   error
}

func (p *fakeDBPool) QueryRow(_ context.Context, sql string, args ...any) DBRow {
	return p.rowFn(sql, args...)
}
func (p *fakeDBPool) Query(_ context.Context, sql string, args ...any) (DBRows, error) {
	return p.queryFn(sql, args...)
}
func (p *fakeDBPool) BeginTx(context.Context, pgx.TxOptions) (DBTx, error) {
	return p.tx, p.txErr
}

func TestVectorCastTypeAndLiteral(t *testing.T) {
	cases := []struct {
		dim  int
		want string
		ok   bool
	}{
		{384, "vector(384)", true},
		{768, "vector(768)", true},
		{1024, "vector(1024)", true},
		{2560, "halfvec(2560)", true},
		{999, "", false},
	}
	for _, tc := range cases {
		got, err := vectorCastType(tc.dim)
		if tc.ok && (err != nil || got != tc.want) {
			t.Fatalf("dim=%d: expected %q, got %q err=%v", tc.dim, tc.want, got, err)
		}
		if !tc.ok && err == nil {
			t.Fatalf("dim=%d: expected error", tc.dim)
		}
	}
	if lit := formatVectorLiteral([]float32{1, 0.5}); lit != "[1.000000,0.500000]" {
		t.Fatalf("unexpected vector literal: %q", lit)
	}
}

func TestPGStore_UnitPathsWithFakeDB(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	pg := 2

	t.Run("SearchVector 2560d halfvec + iterative_scan + minSim filter", func(t *testing.T) {
		tx := &fakeTx{
			queryRows: &fakeRows{data: [][]any{
				{"c1", "d1", "Doc1", "s1", "", 1, &pg, "sec", "high sim", []string{}, now, float32(0.85)},
				{"c2", "d1", "Doc1", "s1", "", 1, &pg, "sec", "low sim", []string{}, now, float32(0.05)},
			}},
		}
		var capturedSQL string
		db := &fakeDBPool{
			tx: tx,
			rowFn: func(string, ...any) DBRow {
				return fakeRow{scanFn: func(dest ...any) error {
					*(dest[0].(*bool)) = true
					*(dest[1].(*bool)) = false
					*(dest[2].(*bool)) = true
					return nil
				}}
			},
			queryFn: func(sql string, _ ...any) (DBRows, error) {
				capturedSQL = sql
				return &fakeRows{}, nil
			},
		}
		store := newPGStoreWithDB(db)

		compat, err := store.CheckVectorCompatibility(ctx, []string{"d1"}, "qwen", 2560)
		if err != nil || !compat.HasMatchingModel {
			t.Fatalf("CheckVectorCompatibility failed: %+v err=%v", compat, err)
		}

		hits, err := store.SearchVector(ctx, []string{"d1"}, make([]float32, 2560), "qwen", 2560, 0.15, 5)
		if err != nil {
			t.Fatalf("SearchVector failed: %v", err)
		}
		if !tx.committed || len(tx.execSQLs) != 1 || !strings.Contains(tx.execSQLs[0], "hnsw.iterative_scan") {
			t.Fatalf("expected iterative_scan + commit, execs=%v committed=%v", tx.execSQLs, tx.committed)
		}
		if len(hits) != 1 || hits[0].ChunkID != "c1" {
			t.Fatalf("expected minSim filter to keep only c1, got %+v", hits)
		}

		if _, err := store.SearchBM25(ctx, []string{"d1"}, "test", 5); err != nil {
			t.Fatalf("SearchBM25 failed: %v", err)
		}
		if !strings.Contains(capturedSQL, "pdb.parse") {
			t.Fatalf("expected ParadeDB query, got %s", capturedSQL)
		}
	})

	t.Run("Graph Store unit paths (seeds, SearchGraph, ExploreGraph)", func(t *testing.T) {
		db := &fakeDBPool{
			queryFn: func(sql string, _ ...any) (DBRows, error) {
				switch {
				case strings.Contains(sql, "MIN(gw.depth)"):
					return &fakeRows{data: [][]any{
						{"c1", "d1", "Doc1", "s1", "", 1, &pg, "sec", "text", []string{}, now, 1, float32(0.8)},
					}}, nil
				case strings.Contains(sql, "canonical_name FROM entities"):
					return &fakeRows{data: [][]any{
						{"e1", "component", "OAuth2"},
					}}, nil
				case strings.Contains(sql, "FROM entity_edges ed"):
					return &fakeRows{data: [][]any{
						{"e1", "e2", "LINKS_TO", "d1", float32(1.0)},
					}}, nil
				default:
					return &fakeRows{data: [][]any{{"e1"}}}, nil
				}
			},
		}
		store := newPGStoreWithDB(db)

		seeds, err := store.FindSeedEntities(ctx, []string{"d1"}, []string{"OAuth2"}, 5)
		if err != nil || len(seeds) != 1 {
			t.Fatalf("FindSeedEntities failed: %v err=%v", seeds, err)
		}
		chunkSeeds, err := store.FindChunkEntities(ctx, []string{"d1"}, []string{"c1"}, 5)
		if err != nil || len(chunkSeeds) != 1 {
			t.Fatalf("FindChunkEntities failed: %v err=%v", chunkSeeds, err)
		}
		hits, sub, err := store.SearchGraph(ctx, []string{"d1"}, seeds, 2, 5)
		if err != nil || len(hits) != 1 || len(sub.Nodes) != 1 || len(sub.Edges) != 1 {
			t.Fatalf("SearchGraph failed: hits=%+v sub=%+v err=%v", hits, sub, err)
		}
		exp, err := store.ExploreGraph(ctx, []string{"d1"}, entity.GraphExploreRequest{EntityName: "OAuth2", Hops: 2})
		if err != nil || len(exp.Nodes) != 1 || len(exp.Edges) != 1 {
			t.Fatalf("ExploreGraph failed: %+v err=%v", exp, err)
		}
		expDoc, err := store.ExploreGraph(ctx, []string{"d1"}, entity.GraphExploreRequest{DocumentID: "d1", Hops: 0})
		if err != nil || len(expDoc.Nodes) != 1 {
			t.Fatalf("ExploreGraph by DocumentID failed: %+v err=%v", expDoc, err)
		}
		expDeniedDoc, err := store.ExploreGraph(ctx, []string{"d1"}, entity.GraphExploreRequest{DocumentID: "d-denied", Hops: 1})
		if err != nil || len(expDeniedDoc.Nodes) != 0 {
			t.Fatalf("expected empty graph for denied DocumentID, got %+v err=%v", expDeniedDoc, err)
		}
		expTop, err := store.ExploreGraph(ctx, []string{"d1"}, entity.GraphExploreRequest{Hops: 5})
		if err != nil || len(expTop.Nodes) != 1 {
			t.Fatalf("ExploreGraph top entities failed: %+v err=%v", expTop, err)
		}
	})

	t.Run("SearchVector error paths and exact-first FindSeedEntities", func(t *testing.T) {
		badDimStore := newPGStoreWithDB(&fakeDBPool{})
		if _, err := badDimStore.SearchVector(ctx, []string{"d1"}, make([]float32, 3), "m", 3, 0.1, 5); err == nil {
			t.Fatal("expected unsupported dim error")
		}
		if _, err := badDimStore.SearchVector(ctx, []string{"d1"}, make([]float32, 10), "m", 384, 0.1, 5); err == nil {
			t.Fatal("expected vec length mismatch error")
		}

		txErrStore := newPGStoreWithDB(&fakeDBPool{txErr: errors.New("tx fail")})
		if _, err := txErrStore.SearchVector(ctx, []string{"d1"}, make([]float32, 384), "m", 384, 0.1, 5); err == nil {
			t.Fatal("expected BeginTx error")
		}

		execErrTx := &fakeTx{execErr: errors.New("set local fail")}
		execErrStore := newPGStoreWithDB(&fakeDBPool{tx: execErrTx})
		if _, err := execErrStore.SearchVector(ctx, []string{"d1"}, make([]float32, 384), "m", 384, 0.1, 5); err == nil || !execErrTx.rolled {
			t.Fatalf("expected Exec error + rollback, got err=%v rolled=%v", err, execErrTx.rolled)
		}

		commitErrTx := &fakeTx{queryRows: &fakeRows{}, commitErr: errors.New("commit fail")}
		commitErrStore := newPGStoreWithDB(&fakeDBPool{tx: commitErrTx})
		if _, err := commitErrStore.SearchVector(ctx, []string{"d1"}, make([]float32, 384), "m", 384, 0.1, 5); err == nil {
			t.Fatal("expected Commit error")
		}

		exactCalls := 0
		exactStore := newPGStoreWithDB(&fakeDBPool{
			queryFn: func(string, ...any) (DBRows, error) {
				exactCalls++
				if exactCalls > 1 {
					t.Fatal("fuzzy fallback must not run after an exact seed match")
				}
				return &fakeRows{data: [][]any{{"e1"}}}, nil
			},
		})
		seeds, err := exactStore.FindSeedEntities(ctx, []string{"d1"}, []string{"AlphaGate"}, 5)
		if err != nil || len(seeds) != 1 || seeds[0] != "e1" {
			t.Fatalf("expected exact seed only, got %v err=%v", seeds, err)
		}

		fuzzyCalls := 0
		fuzzyStore := newPGStoreWithDB(&fakeDBPool{
			queryFn: func(string, ...any) (DBRows, error) {
				fuzzyCalls++
				if fuzzyCalls == 1 {
					return &fakeRows{}, nil
				}
				return &fakeRows{data: [][]any{{"e2"}}}, nil
			},
		})
		seeds, err = fuzzyStore.FindSeedEntities(ctx, []string{"d1"}, []string{"AlphaGate"}, 5)
		if err != nil || len(seeds) != 1 || seeds[0] != "e2" || fuzzyCalls != 2 {
			t.Fatalf("expected fuzzy fallback after empty exact match, got %v calls=%d err=%v", seeds, fuzzyCalls, err)
		}
	})

	t.Run("Nil DB pool and Config normalization", func(t *testing.T) {
		norm := normalizeConfig(Config{})
		if norm.RRFK != 60 || norm.MaxTopK != 50 || norm.MaxHops != 2 || norm.DeniedDemandWorkers != 2 {
			t.Fatalf("unexpected normalizeConfig defaults: %+v", norm)
		}
		nilStore := NewPGStore(nil)
		if _, err := nilStore.SearchBM25(ctx, []string{"d1"}, "q", 5); err == nil {
			t.Fatal("expected error on nil pool SearchBM25")
		}
		if _, err := nilStore.CheckVectorCompatibility(ctx, []string{"d1"}, "m", 384); err == nil {
			t.Fatal("expected error on nil pool CheckVectorCompatibility")
		}
		if _, err := nilStore.SearchVector(ctx, []string{"d1"}, make([]float32, 384), "m", 384, 0.1, 5); err == nil {
			t.Fatal("expected error on nil pool SearchVector")
		}
		if _, err := nilStore.FindSeedEntities(ctx, []string{"d1"}, []string{"abc"}, 5); err == nil {
			t.Fatal("expected error on nil pool FindSeedEntities")
		}
		if _, err := nilStore.FindChunkEntities(ctx, []string{"d1"}, []string{"c1"}, 5); err == nil {
			t.Fatal("expected error on nil pool FindChunkEntities")
		}
		if _, _, err := nilStore.SearchGraph(ctx, []string{"d1"}, []string{"e1"}, 1, 5); err == nil {
			t.Fatal("expected error on nil pool SearchGraph")
		}
		if _, err := nilStore.ExploreGraph(ctx, []string{"d1"}, entity.GraphExploreRequest{}); err == nil {
			t.Fatal("expected error on nil pool ExploreGraph")
		}
	})
}
