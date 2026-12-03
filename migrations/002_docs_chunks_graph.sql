-- ============================================================================
-- 3. DOCUMENTS, VERSIONS, CHUNKS AND HYBRIDS (PGVECTOR + PARADEDB BM25)
-- ============================================================================
CREATE TABLE IF NOT EXISTS documents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    source_id UUID NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    external_id TEXT NOT NULL,
    title TEXT NOT NULL,
    mime_type TEXT NOT NULL DEFAULT 'text/plain',
    source_url TEXT,
    owner_id UUID NOT NULL REFERENCES users(id),
    current_version INT NOT NULL DEFAULT 1,
    current_version_id UUID,
    sensitivity_flags TEXT[] NOT NULL DEFAULT '{}',
    tags TEXT[] NOT NULL DEFAULT '{}',
    index_status TEXT NOT NULL DEFAULT 'pending' CHECK (index_status IN ('pending', 'indexed', 'bm25_only', 'error')),
    index_error TEXT,
    deleted_at TIMESTAMPTZ,
    purge_after TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (source_id, external_id)
);

CREATE INDEX IF NOT EXISTS idx_documents_active ON documents (source_id) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_documents_purge ON documents (purge_after) WHERE deleted_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_documents_owner ON documents (owner_id);

CREATE TABLE IF NOT EXISTS document_versions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    document_id UUID NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    version_num INT NOT NULL,
    content_sha256 TEXT NOT NULL,
    raw_content TEXT NOT NULL,
    metadata_json JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (document_id, version_num)
);

CREATE TABLE IF NOT EXISTS chunks (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    document_id UUID NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    version_id UUID NOT NULL REFERENCES document_versions(id) ON DELETE CASCADE,
    source_id UUID NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    chunk_index INT NOT NULL,
    section_path TEXT NOT NULL DEFAULT '',
    page_number INT,
    content_text TEXT NOT NULL,
    search_text TEXT NOT NULL,
    embedding_model TEXT NOT NULL DEFAULT '',
    embedding_dim INT NOT NULL DEFAULT 0,
    embedding vector,
    char_start INT NOT NULL DEFAULT 0,
    char_end INT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_chunks_doc ON chunks (document_id);
CREATE INDEX IF NOT EXISTS idx_chunks_version ON chunks (document_id, version_id);
CREATE INDEX IF NOT EXISTS idx_chunks_source ON chunks (source_id);

-- Partial expression HNSW indexes per supported embedding dimension
CREATE INDEX IF NOT EXISTS idx_chunks_emb_384  ON chunks USING hnsw ((embedding::vector(384))  vector_cosine_ops) WHERE embedding_dim = 384;
CREATE INDEX IF NOT EXISTS idx_chunks_emb_768  ON chunks USING hnsw ((embedding::vector(768))  vector_cosine_ops) WHERE embedding_dim = 768;
CREATE INDEX IF NOT EXISTS idx_chunks_emb_1024 ON chunks USING hnsw ((embedding::vector(1024)) vector_cosine_ops) WHERE embedding_dim = 1024;
CREATE INDEX IF NOT EXISTS idx_chunks_emb_2560 ON chunks USING hnsw ((embedding::halfvec(2560)) halfvec_cosine_ops) WHERE embedding_dim = 2560;

-- Native ParadeDB BM25 index with Russian Snowball stemmer
CREATE INDEX IF NOT EXISTS idx_chunks_bm25 ON chunks USING paradedb (
    id,
    document_id,
    source_id,
    (search_text::pdb.unicode_words('stemmer=russian'))
);

-- ============================================================================
-- 4. ENTITY GRAPH WITH PROVENANCE-LEVEL ACL
-- ============================================================================
CREATE TABLE IF NOT EXISTS entities (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    entity_type TEXT NOT NULL,
    canonical_name TEXT NOT NULL,
    alias_of UUID REFERENCES entities(id) ON DELETE SET NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (entity_type, canonical_name)
);

CREATE INDEX IF NOT EXISTS idx_entities_name_trgm ON entities USING gin (canonical_name gin_trgm_ops);

CREATE TABLE IF NOT EXISTS entity_mentions (
    entity_id UUID NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    document_id UUID NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    version_id UUID NOT NULL REFERENCES document_versions(id) ON DELETE CASCADE,
    source_id UUID NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    chunk_id UUID NOT NULL REFERENCES chunks(id) ON DELETE CASCADE,
    PRIMARY KEY (entity_id, chunk_id)
);

CREATE INDEX IF NOT EXISTS idx_entity_mentions_doc ON entity_mentions (document_id);

CREATE TABLE IF NOT EXISTS entity_edges (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    from_entity_id UUID NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    to_entity_id UUID NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    relation_type TEXT NOT NULL,
    document_id UUID NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    version_id UUID NOT NULL REFERENCES document_versions(id) ON DELETE CASCADE,
    source_id UUID NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    weight REAL NOT NULL DEFAULT 1.0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (from_entity_id, to_entity_id, relation_type, document_id)
);

CREATE INDEX IF NOT EXISTS idx_entity_edges_from ON entity_edges (from_entity_id, document_id);
CREATE INDEX IF NOT EXISTS idx_entity_edges_to ON entity_edges (to_entity_id, document_id);
