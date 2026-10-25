-- VulnScope schema, modeled on the OSV schema (https://ossf.github.io/osv-schema/).
-- Idempotent: safe to run against an existing database.

-- Needed later for embeddings (Phase 1, step 4).
CREATE EXTENSION IF NOT EXISTS vector;

-- One row per advisory. `id` is the source's primary ID (GHSA-..., PYSEC-..., etc.).
CREATE TABLE IF NOT EXISTS advisories (
    id           text PRIMARY KEY,
    aliases      text[]      NOT NULL DEFAULT '{}',  -- CVE and other cross-source IDs
    summary      text,
    details      text,
    severity     text CHECK (severity IN ('low', 'moderate', 'high', 'critical')),
    cvss_vector  text,                               -- e.g. CVSS:3.1/AV:N/AC:L/...
    cvss_score   numeric(3, 1) CHECK (cvss_score BETWEEN 0 AND 10),
    published    timestamptz,
    modified     timestamptz NOT NULL,               -- upsert key: only overwrite when newer
    withdrawn    timestamptz,
    source       text        NOT NULL CHECK (source IN ('ghsa', 'osv')),
    raw          jsonb       NOT NULL,               -- original record, for re-parsing without re-downloading
    ingested_at  timestamptz NOT NULL DEFAULT now()
);

-- Exact-ID lookup by alias: WHERE aliases @> ARRAY['CVE-2021-44228']
CREATE INDEX IF NOT EXISTS advisories_aliases_idx ON advisories USING gin (aliases);
CREATE INDEX IF NOT EXISTS advisories_published_idx ON advisories (published);

-- One row per affected interval. An OSV range's event list is flattened into
-- (introduced, fixed | last_affected) pairs, so one OSV `affected` entry can yield several rows.
CREATE TABLE IF NOT EXISTS affected (
    id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    advisory_id    text NOT NULL REFERENCES advisories (id) ON DELETE CASCADE,
    ecosystem      text NOT NULL,                    -- OSV ecosystem name: npm, PyPI, ...
    package        text NOT NULL,
    range_type     text NOT NULL CHECK (range_type IN ('SEMVER', 'ECOSYSTEM', 'GIT')),
    introduced     text NOT NULL DEFAULT '0',        -- '0' means all versions before `fixed`
    fixed          text,                             -- first unaffected version (exclusive bound)
    last_affected  text,                             -- last affected version (inclusive bound)
    -- GHSA's hint when no fix exists, e.g. '<= 2.3.1'. OSV leaves such ranges open-ended.
    last_known_affected_range text,
    CHECK (fixed IS NULL OR last_affected IS NULL)
);

CREATE INDEX IF NOT EXISTS affected_package_idx ON affected (ecosystem, package);
CREATE INDEX IF NOT EXISTS affected_advisory_idx ON affected (advisory_id);

-- Explicit affected versions, for OSV `affected` entries that list versions but no ranges.
-- (When ranges exist, OSV's version list is derived from them, so it is not stored.)
CREATE TABLE IF NOT EXISTS affected_versions (
    advisory_id  text NOT NULL REFERENCES advisories (id) ON DELETE CASCADE,
    ecosystem    text NOT NULL,
    package      text NOT NULL,
    version      text NOT NULL,
    PRIMARY KEY (advisory_id, ecosystem, package, version)
);

CREATE INDEX IF NOT EXISTS affected_versions_package_idx ON affected_versions (ecosystem, package);

-- `references` is a reserved word in SQL, hence the prefix.
CREATE TABLE IF NOT EXISTS advisory_references (
    advisory_id  text NOT NULL REFERENCES advisories (id) ON DELETE CASCADE,
    type         text NOT NULL,                      -- OSV type: ADVISORY, FIX, REPORT, WEB, ...
    url          text NOT NULL,
    PRIMARY KEY (advisory_id, type, url)
);

CREATE TABLE IF NOT EXISTS cwe_map (
    advisory_id  text NOT NULL REFERENCES advisories (id) ON DELETE CASCADE,
    cwe_id       text NOT NULL CHECK (cwe_id ~ '^CWE-[0-9]+$'),
    PRIMARY KEY (advisory_id, cwe_id)
);

CREATE INDEX IF NOT EXISTS cwe_map_cwe_idx ON cwe_map (cwe_id);

-- Retrieval chunks. Baseline: one chunk per advisory (chunk_index 0). The column's dimension is
-- fixed to the embedding model (BAAI/bge-small-en-v1.5, 384-d); a model with another size
-- needs its own column or table.
CREATE TABLE IF NOT EXISTS chunks (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    advisory_id         text        NOT NULL REFERENCES advisories (id) ON DELETE CASCADE,
    chunk_index         int         NOT NULL DEFAULT 0,
    content             text        NOT NULL,
    embedding_model     text        NOT NULL,
    embedding           vector(384) NOT NULL,
    advisory_modified   timestamptz NOT NULL,  -- re-embed when the advisory's `modified` moves past this
    UNIQUE (advisory_id, chunk_index)
);

CREATE INDEX IF NOT EXISTS chunks_embedding_idx ON chunks USING hnsw (embedding vector_cosine_ops);

-- Full-text index over chunk content, for hybrid retrieval (Phase 3, experiment 1). A separate
-- table rather than a generated column on chunks, so building it doesn't rewrite chunks.
-- Kept in sync by `python -m ingest.fts` (incremental, like ingest.embed).
CREATE TABLE IF NOT EXISTS chunk_search (
    chunk_id    bigint   PRIMARY KEY REFERENCES chunks (id) ON DELETE CASCADE,
    content_md5 text     NOT NULL,  -- rebuild the row when the chunk's content changes
    tsv         tsvector NOT NULL
);
CREATE INDEX IF NOT EXISTS chunk_search_tsv_idx ON chunk_search USING gin (tsv);

-- Enriched chunks (Phase 3, experiment 2a): one per advisory, like `chunks`, with a header of
-- CWEs, severity and affected ranges. Separate tables so the plain chunks, and the configs that
-- use them, stay exactly as they were. Built by `python -m ingest.embed --chunking
-- per-advisory-enriched` and `python -m ingest.fts --chunking per-advisory-enriched`.
CREATE TABLE IF NOT EXISTS chunks_enriched (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    advisory_id         text        NOT NULL REFERENCES advisories (id) ON DELETE CASCADE,
    chunk_index         int         NOT NULL DEFAULT 0,
    content             text        NOT NULL,
    embedding_model     text        NOT NULL,
    embedding           vector(384) NOT NULL,
    advisory_modified   timestamptz NOT NULL,
    UNIQUE (advisory_id, chunk_index)
);

CREATE INDEX IF NOT EXISTS chunks_enriched_embedding_idx
    ON chunks_enriched USING hnsw (embedding vector_cosine_ops);

CREATE TABLE IF NOT EXISTS chunk_search_enriched (
    chunk_id    bigint   PRIMARY KEY REFERENCES chunks_enriched (id) ON DELETE CASCADE,
    content_md5 text     NOT NULL,
    tsv         tsvector NOT NULL
);
CREATE INDEX IF NOT EXISTS chunk_search_enriched_tsv_idx
    ON chunk_search_enriched USING gin (tsv);

-- Fixed-size chunks (Phase 3, experiment 2b): the enriched header and summary repeated over
-- overlapping windows of the details, chunk_index 0..n-1 per advisory. Built by
-- `python -m ingest.embed --chunking fixed-size` and `python -m ingest.fts --chunking fixed-size`.
CREATE TABLE IF NOT EXISTS chunks_fixed (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    advisory_id         text        NOT NULL REFERENCES advisories (id) ON DELETE CASCADE,
    chunk_index         int         NOT NULL DEFAULT 0,
    content             text        NOT NULL,
    embedding_model     text        NOT NULL,
    embedding           vector(384) NOT NULL,
    advisory_modified   timestamptz NOT NULL,
    UNIQUE (advisory_id, chunk_index)
);

CREATE INDEX IF NOT EXISTS chunks_fixed_embedding_idx
    ON chunks_fixed USING hnsw (embedding vector_cosine_ops);

CREATE TABLE IF NOT EXISTS chunk_search_fixed (
    chunk_id    bigint   PRIMARY KEY REFERENCES chunks_fixed (id) ON DELETE CASCADE,
    content_md5 text     NOT NULL,
    tsv         tsvector NOT NULL
);
CREATE INDEX IF NOT EXISTS chunk_search_fixed_tsv_idx ON chunk_search_fixed USING gin (tsv);

-- Package filter (experiment 2b): affected rows by case-insensitive package name.
CREATE INDEX IF NOT EXISTS affected_package_lower_idx ON affected (ecosystem, lower(package));
CREATE INDEX IF NOT EXISTS affected_versions_package_lower_idx
    ON affected_versions (ecosystem, lower(package));

-- Experiment 4: the fixed-size windows embedded with bge-m3 (1,024 dimensions), with their own
-- full-text index, so the default model's tables stay as they were.
CREATE TABLE IF NOT EXISTS chunks_fixed_m3 (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    advisory_id         text        NOT NULL REFERENCES advisories (id) ON DELETE CASCADE,
    chunk_index         int         NOT NULL DEFAULT 0,
    content             text        NOT NULL,
    embedding_model     text        NOT NULL,
    embedding           vector(1024) NOT NULL,
    advisory_modified   timestamptz NOT NULL,
    UNIQUE (advisory_id, chunk_index)
);

CREATE INDEX IF NOT EXISTS chunks_fixed_m3_embedding_idx
    ON chunks_fixed_m3 USING hnsw (embedding vector_cosine_ops);

CREATE TABLE IF NOT EXISTS chunk_search_fixed_m3 (
    chunk_id    bigint   PRIMARY KEY REFERENCES chunks_fixed_m3 (id) ON DELETE CASCADE,
    content_md5 text     NOT NULL,
    tsv         tsvector NOT NULL
);
CREATE INDEX IF NOT EXISTS chunk_search_fixed_m3_tsv_idx ON chunk_search_fixed_m3 USING gin (tsv);

-- Exploitation signals for the triage agent (Phase 4), keyed by CVE. Reloaded in full from the
-- feeds by `uv run python -m ingest.threat`.
-- CISA's Known Exploited Vulnerabilities catalog.
CREATE TABLE IF NOT EXISTS kev (
    cve_id      text PRIMARY KEY,
    vendor      text NOT NULL,
    product     text NOT NULL,
    name        text NOT NULL,
    date_added  date NOT NULL,
    due_date    date,
    ransomware  boolean NOT NULL,                    -- knownRansomwareCampaignUse = 'Known'
    catalog     text NOT NULL                        -- catalogVersion of the feed it came from
);

-- FIRST's Exploit Prediction Scoring System: the chance of exploitation in the next 30 days.
CREATE TABLE IF NOT EXISTS epss (
    cve_id      text PRIMARY KEY,
    score       real NOT NULL CHECK (score BETWEEN 0 AND 1),
    percentile  real NOT NULL CHECK (percentile BETWEEN 0 AND 1),
    score_date  date NOT NULL
);

-- The triage agent's package lookups (agent/tools.py) compare names as PEP 503 does for PyPI
-- (case and runs of -, _ and . ignored) and case-insensitively for npm.
CREATE INDEX IF NOT EXISTS affected_package_norm_idx ON affected (
    (CASE ecosystem WHEN 'PyPI' THEN regexp_replace(lower(package), '[-_.]+', '-', 'g')
     ELSE lower(package) END), ecosystem);
CREATE INDEX IF NOT EXISTS affected_versions_package_norm_idx ON affected_versions (
    (CASE ecosystem WHEN 'PyPI' THEN regexp_replace(lower(package), '[-_.]+', '-', 'g')
     ELSE lower(package) END), ecosystem);
