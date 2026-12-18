# exhume_indexer

## Contact/account foundation (0.8)

`contacts` builds a separately bound, rebuildable SQLite projection of typed
contact observations and message parties. Its paged APIs expose contacts,
accounts, attributed messages, interaction counts and coverage issues, with
publication checks to reject stale results. Accounts remain scoped to their
acquired stores and evidence. Group membership never produces a person-to-person
message count.

Using the 0.8 API from the workspace:

```sh
cargo run -p exhume_indexer --example contacts -- \
  --index /analysis/evidence.sqlite --projection /analysis/contacts.sqlite \
  --source-id case-01-phone-01 --evidence-id 1 --build --mode accounts
```

Add `--phone-region BE` only to explicitly supply parsing context for national
numbers in the selected evidence. Use `--mode contacts`, `messages`,
`interactions` or `issues`, and `--account-id` to drill into an account. Existing
artefacts must first be re-extracted with the updated parsers.

The `exhume_indexer` documentation is maintained at [forensicxlab.com](https://www.forensicxlab.com/docs/exhume_indexer/getting-started).

## Optional evidence search

`--search-index <derived.sqlite>` builds a separate keyword and relationship index
after the normal extraction/recovery phases. For example:

```sh
exhume_indexer --body /evidence/acquired-folder --database /analysis/evidence.sqlite \
  --extract-artefacts --search-index /analysis/evidence.search.sqlite --json-report
```

The reusable `retrieval` module exposes cancellable `build`, `status`, and typed
`retrieve` APIs. Searches return bounded passages with exact record, partition,
file and byte locators. Structured records/aggregates remain available without a
search sidecar. Chat relationships describe recorded accounts, conversations and
identifiers, not established person identities. Historical AI interpretations
are excluded from the source corpus.

Publication tracking invalidates projections after canonical changes, including
recovery and deletion. Legacy read-only databases use a content fingerprint;
writable index initialization installs transactional tracking.
Builds require this tracking so concurrent change-and-restore cycles cannot
produce a mixed projection; Thanatology's explicit Build action upgrades legacy
derived indexes automatically. Failed/cancelled
search builds retain the previous generation. Default builds cover at most
500,000 records and 1,000,000 passages; omissions and limits remain explicit.

Embedding batches can be supplied by a caller through `embedding_inputs` and
`store_embeddings`; the indexer itself makes no model requests. The initial vector
engine performs a bounded exact cosine scan of up to 50,000 eligible vectors and
reports incomplete profile/scan coverage. It is not an ANN engine. Model-profile
changes are kept separate; embedding reuse requires unchanged passage identities.

## Optional MCP handoff

Pass both `--mcp-manifest <new.json>` and `--mcp-workspace <separate-directory>`
to publish a configuration for `exhume-mcp` after indexing. For example:

```sh
exhume_indexer --body /evidence/acquired-folder --database /analysis/evidence.sqlite \
  --extract-artefacts --mcp-manifest /analysis/evidence.mcp.json \
  --mcp-workspace /analysis/evidence-mcp --json-report
```

This explicitly opts into MCP writes to the separate derived workspace, including
retrieval snapshots and exports. It does not start an MCP server. Register the
`exhume-mcp` executable with `--manifest /analysis/evidence.mcp.json` in your MCP
client. The registered source ID is `evidence`. Supplied evidence and index remain
read-only when served by MCP; normal indexer operation still writes its index.

The manifest uses absolute paths and the actual evidence ID. A new opt-in indexing
run also stores the canonical source path in its evidence registration so MCP can
launch from another working directory. Handoff requires a single-source index;
retrying an older index with a relative registered path does not rewrite it solely
to export configuration. The manifest must be outside the MCP workspace, and its
parent directory must already exist. Existing
manifests, original-evidence overlaps, index/SQLite sidecar collisions, and output
aliases are rejected before indexing. A failed or cancelled run publishes no
manifest. Useful partial coverage can publish one while preserving exit code 2
and the index coverage report; the manifest is not a completeness assertion.

MCP may build its own workspace retrieval snapshot with `index.build` in
`retrieval` mode. This reuses the canonical index without extracting artefacts
again; a separate `--search-index` output is not automatically adopted by MCP.

Recovered credential-store entries are saved as exact BLOB values in the analysis
SQLite database, shared by CLI and library application recovery. Supplied unlock
passwords stay operation-local. `recovery::secrets` provides bounded result pages
and explicit value access; store passwords and keys are excluded from normal
artefact search/JSON and CLI reports. Anyone who can read the analysis database
can read its recovered values.
