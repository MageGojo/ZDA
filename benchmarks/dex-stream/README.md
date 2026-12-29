<!-- Modified by APIzero for ZDA. See NOTICE. -->
# Paged DEX checks

These checks construct DEX 039 files and a small synthetic ZIP. They need Python 3.10 or later, the CLI and optionally the MCP server. They never install a package. Run from the repository root. Keep Python assertions enabled.

```sh
cargo build --locked --release --bin zda --bin zda-mcp
python3 benchmarks/dex-stream/check.py target/release/zda \
  --server target/release/zda-mcp --rows 1000003 --all-pages
python3 benchmarks/dex-stream/check.py target/release/zda \
  --server target/release/zda-mcp --mib 272 --rows 100003 --all-pages
```

Add `--before /path/to/older/zda` to create old artifacts first and verify that their IDs still reopen after the new run. Linux hosts with GNU time also report peak resident KiB for the individual CLI processes. The temporary directory holds separate stores for the CLI, sweep, MCP and archive checks.

## One method larger than a shared pack

Allow several minutes and at least 10 GiB of temporary space. The check counts actual bytes on disk, verifies the ordinal and length of every segment and temporarily removes one segment from its own fixture to test error handling.

```sh
python3 benchmarks/dex-stream/check.py target/release/zda \
  --server target/release/zda-mcp --rows 8100003 --mib 65 --require-gib --all-pages
```

The declared method starts past 64 MiB, after a sorted string, and ends in a known return. The check compares pinned CLI, batch and MCP artifacts and, with `--all-pages`, verifies every saved instruction, pseudocode span, original byte sequence and continuation. The small twin tests method length independently of file size. The ZIP checks search continuation and explicit expansion quotas.

## Shared switches

Each of two fixtures has 1,024 dispatch sites and a single table of 65,535 entries. One uses a packed table and one uses sparse keys. Only the final key targets each site's adjacent return. The check reads all encoded spans, keys, target deltas, switch bases and return reachability. When an MCP server is supplied its sweep must reproduce the CLI artifact pin. Rust tests also cover an invalid final base and a duplicate sparse key.

## Exception evidence

A separate fixture has 1,180 nonoverlapping protected ranges. The first 530 reference distinct catch-all handlers. The remaining 650 share a final handler with 17,311 distinct class references followed by a catch-all. Its start fits the DEX handler offset and its encoded targets extend beyond 64 KiB. The test reads each target, verifies its type index and destination and reassembles the original encoded bytes. It also checks that the final handler is reachable only through the exception graph.

These are coverage and persistence tests for the supported Dalvik instructions. They do not establish equivalence to original Java or Kotlin source.

## Concurrent requests for the same method

```sh
python3 benchmarks/dex-stream/parallel_publish.py target/release/zda
```

Four raw instruction requests, four pseudocode requests and a sweep share a fresh store and a DEX containing one 1,081,007-instruction method beyond 64 MiB. The sweep tries to overlap the segmented write. Depending on scheduling, the result may already be complete or the sweep may leave the method pending. Only the second case needs a resume. The check reuses the sweep ID, verifies one stable ID per kind of output and checks paired pages at earlier boundaries and at the last instruction.
