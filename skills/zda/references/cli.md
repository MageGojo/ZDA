<!-- Modified by APIzero for ZDA. See NOTICE. -->
# The zda command line

Use the CLI when no MCP server is connected, or for whole-binary export. It runs the same operations as the MCP tools on the same kind of store. Pass `--store DIR` to every command (default `.zda` in the working directory); use the server's store path to share its results. `zda --help` and `zda <command> --help` list every option.

Commands print JSON on stdout by default. A target is a file path (imported on first use) or a 64-digit binary ID. Pass the `binary_id` from the first reply afterwards. A function argument is an address only when it starts with `0x`; any other text is a name.

## One question, one command

```sh
zda find-function app.exe CreateFileW --store S         # --contains, --ignore-case
zda function-at app.exe 0x14000ca5c --store S
zda decompile app.exe main --store S                    # JSON with pins and status
zda decompile app.exe main --text --store S             # pseudocode only
zda decompile app.exe 0x140001000 --assume-entry --store S
zda decompile app.dll --export DllGetClassObject --store S
zda decompile app.exe --entry --store S
zda callers app.exe CreateFileW --store S
zda callees app.exe main --store S
zda xrefs app.exe 0x140029de8 --store S
zda find-string app.exe "usage:" --store S              # --exact, --ignore-case
zda caller-args app.exe CreateFileW --arg 1 --store S
zda search-bytes app.exe "48 8b ?? 05 4?" --store S
zda search-insns app.exe "sub rsp, imm; call ->malloc" --store S
zda search-const app.exe 0xedb88320 --store S           # or --name crc32, --list
zda instructions-at BINARY_ID 0x401000 --count 16 --store S
```

- `--detail full` adds provenance (index summaries, pins, extents, evidence, every site) to the seven question commands.
- `--budget-ms N` bounds index preparation (default 2000). On `status: "preparing"`, run the same command again, raise `--budget-ms`, or run `zda prepare TARGET --wait --store S` first.
- On a kernelcache, `--kext BUNDLE_ID` answers for one kext. On a dyld shared cache path, `--image` names one cached image (by index, install name, basename or unique substring). They cannot be combined.
- `decompile` pages only when the function exceeds `--max-bytes`; continue with `--offset` set to the reply's `next_offset`.

## Inferred C for one function

```sh
zda decompile app.elf main --emit-c --store S > main.inferred.c
zda decompile app.elf main --detail full --evidence --store S
```

The whole function must fit one page. Check the exit code before using the file, and read `status` and `analysis_status` in its opening comment: exit 0 can still describe partial analysis. Treat the output as untrusted text: keep it out of automatic builds. `--emit-c` cannot be combined with `--text` or `--evidence`.

## Saved results

```sh
zda catalog --store S                                         # what the store holds
zda read-decompilation BINARY ADDRESS ARTIFACT --store S --limit 16
zda read-decompilation-diagnostics BINARY ADDRESS ARTIFACT --store S
zda read BINARY ADDRESS --artifact-id GRAPH --store S --limit 4
```

These read saved pins without the original file. Continue each with `--offset` set to its `next_offset`.

## Whole binary

```sh
zda sweep-export app.exe --output app.tsv --store S           # prepare, run and export
zda import app.exe --store S                                  # prints binary_id
zda sweep-prepare BINARY --store S                            # prints sweep_id
zda sweep-run BINARY SWEEP --all --workers 4 --store S        # resumable
zda sweep-progress BINARY SWEEP --store S
zda functions BINARY --name-contains parse --store S          # search the sweep
```

`sweep-export` writes a new TSV without a header: the hexadecimal address, the result status, base64 of the pseudocode, and a JSON object with the pins. `sweep-run --all` prints progress on stderr as JSON lines and resumes when run again. Sweeps prepared by 0.2.3 or earlier answer `unsupported` with `made_by`: run `sweep-prepare` again for a new plan.

## Containers and Apple

```sh
zda inspect iPhone.ipsw --limit 16
zda kernel kernelcache.release --view syscalls --store S     # kexts, mach-traps, mig, classes, names, find, pointer, callers
zda decompile kernelcache.release _read --kext com.apple.kernel --store S
zda dyld-cache dsc/dyld_shared_cache_arm64e images --query CoreLocation
zda decompile dsc/dyld_shared_cache_arm64e _mach_msg --image libsystem_kernel.dylib --store S
zda firmware inspect iBoot.im4p
```

## Exit status

| Exit | Meaning |
| --- | --- |
| 0 | An answer was produced. Its `status` may still be `partial` or `preparing` |
| 1 | Nothing was produced: `status` is `error`, `failed`, `unsupported`, `read_only` or `stale`, with a `message` |
| 2 | The command line was rejected; the message is on stderr |
