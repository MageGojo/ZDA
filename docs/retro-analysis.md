<!-- Modified by APIzero for ZDA. See NOTICE. -->
# DOS and 8-bit programs

These are static analysis targets. The loader reads bytes and records an
address map. It never starts a guest program. A `partial` result means the
listing has gaps or relies on an unknown calling convention. A visible
register input or an observed accumulator value at a return provides no
source-level parameter or result type.

## Real-mode DOS

The reader recognizes a valid DOS MZ header after checking for a secondary
executable header. Read a plain MZ program with the usual commands. COM
has no identifying header and requires explicit selection.

```sh
zda decompile program.exe --entry
zda firmware inspect program.com --arch dos-com
zda firmware select program.com --arch dos-com --store work
zda decompile BINARY_ID 0x100 --store work
```

Use the `binary_id` from selection. Each command must point at the same
store. A COM view loads 1 through 65,278 bytes starting at 0x100, with a
shared initial segment and space for the initial zero stack word.

* MZ addresses are load-relative `(segment << 16) | offset`. For example,
  `0x10034` and `0x40004` identify the same byte, 0x44 bytes into the load
  image. A near transfer keeps the segment window. The stack and code
  segments and verified relocation words supply at most 128 windows.
  DS and ES initially reference the PSP. The loader accounts for minimum
  allocation without treating its uninitialized tail as file contents.
* Runtime memory expressions use `(segment_register << 4) + offset16`.
  BP and stack operations default to SS. Explicit segment overrides and
  changes to DS or ES are reflected in subsequent ordinary loads and stores.
  LEA computes the offset alone. The evaluator makes no A20 assumption.
* A possible word return in AX requires a definition of both bytes along
  every path to that return. The definitions may come from different
  instructions. A sole AH or AL write leaves the return type open.
* `RCL` and `RCR` use a 9- or 17-bit rotation including the carry.
  The operation name marks a high-byte destination and a CL count.
  Immediate counts are explicit. As for the other shifts, the analysis
  assumes the [286 and later count mask](https://www.felixcloutier.com/x86/rcl:rcr:rol:ror).
  On an original 8086 a count of 32 or more can give a different result.
  A memory rotation that can have zero effective steps stays opaque.
* A segment override on [MOVS](https://www.felixcloutier.com/x86/movs:movsb:movsw:movsd:movsq),
  [CMPS](https://www.felixcloutier.com/x86/cmps:cmpsb:cmpsw:cmpsd:cmpsq) or
  [LODS](https://www.felixcloutier.com/x86/lods:lodsb:lodsw:lodsd:lodsq)
  selects CS, SS, ES or the default DS for the source at SI. A destination
  at DI still uses ES. A zero count suppresses a repeated transfer. A
  repeated LODSW alone therefore cannot establish a word result in AX.
* A relocated far pointer may identify a call or a jump. A relocated
  immediate followed by a segment-register load can identify data. The
  instruction stream retains the relocation and the segment operand.
  Direct references are based on reachable instructions and local evidence.
  An indirect far call reads a full 16:16 pointer. A far jump also changes
  CS. A writable pointer alone cannot identify a fixed callee.
* A word comparison and an unsigned JA or JAE can bound a near jump
  through `CS:[BX+table]`, SI or DI. The index must be doubled immediately
  before the jump. The graph records raw bytes, file offsets and targets.
  `xrefs` reports the table slots. A `switch` requires the same guard and
  address expression in the decompiler. The analysis assumes the program
  leaves those table words unchanged. A path around the guard, a segment
  relocation touching the table, or overlapping code prevents recovery.
* When AH is known, documented INT 21h services can be named, for example
  `DOS_21h_09h_display_string`. The lift keeps the source address for AH
  and models unknown register, memory and flag results. Unclassified
  services stop traversal. By default INT 34h through 3Dh terminate a
  path and may carry a hint about floating-point emulation. INT 3Fh
  always terminates the path because it can transfer to an overlay.
* Word-mode effects include near and far returns, LDS/LES, multiply and
  divide, repeated byte and word strings, loops, rotates, ENTER with zero
  nesting and PUSHA/POPA. Port I/O and interrupt-mask changes are symbolic
  effects. PUSHF/POPF retain the stack dependency. Machine-specific flag
  bits and hardware results stay unknown.
* Common hardware x87 instructions appear as ordered `__x87_*`
  operations. The names distinguish 32-, 64- and 80-bit memory
  operands, stack order and popping forms. `disp16` is the displacement
  modulo 65536. The actual coprocessor values, rounding and exceptions
  remain unmodeled.
* `xrefs` distinguishes path reads and buffer writes at an INT 21h
  service. For example, reading a file with AH=3Fh writes the caller's
  buffer. A file read or write requires a known nonzero CX for a buffer
  reference. A clobber of a byte of DX or CX invalidates the whole word.

### Optional software floating point

Use these views only for programs known to use the DOS x87 emulator
convention described in [Ralf Brown's interrupt list, interrupts 34h–3Fh](https://files.mpoli.fi/unpacked/software/programm/general/inter46c.zip/interrup.i).
An interrupt number alone cannot establish which handler is installed.

```sh
zda firmware select program.exe --arch dos-mz-x87 --store work
zda decompile BINARY_ID --entry --store work
zda firmware select program.com --arch dos-com-x87 --store work
zda decompile BINARY_ID 0x100 --store work
```

The MCP `apple_firmware` tool accepts the same `arch` strings with
`operation` set to `select`. Each view has its own `binary_id`. Opening
the original MZ or a `dos-com` view retains the default interrupt handling.
The MZ view checks the parent layout and retains its relocation records.

INT 34h through 3Bh stand for ESC D8h through DFh and use the following
ModR/M and displacement. INT 3Ch encodes a segment override and ESC number
before a memory operand. INT 3Dh stands for WAIT. A successful decode keeps
the original bytes in one instruction and displays the assumed operation
as `__dos_int35_emulated_x87_fld1` or a similar name. Results remain
`partial`. Unrecognized forms, truncated operands, segment crossings and
overlapping relocation words stop the path at the interrupt.

### Optional frame interpretation

```sh
zda decompile program.exe 0x10020 --abi cdecl
zda decompile BINARY_ID 0x180 --abi pascal --store work
```

Use `abi` on the MCP `decompile` tool. The saved graph, text and artifact ID
remain unchanged. The optional reply field `decompilation.dos_abi` includes
the return form and cleanup size, observed far loads and up to 16 sites
where PUSH CS immediately precedes a near call. Those sites suggest a
far return in the current code segment. A stack scan requires consistent
returns and a standard BP frame. It stops at a control transfer, possible
aliasing store or frame change. At most 16 word positions from the first
128 instructions after the prologue are shown.

* `none` reports observations without assigning words. Omit the option
  to leave out the frame report as well.
* `cdecl` orders the words from BP+4 for near or BP+6 for far returns.
  Callee cleanup conflicts with this choice.
* `pascal` uses the verified cleanup size to number words in reverse
  stack-address order. No words outside that area are listed.
* `watcom` shows full-word reads before writes in AX, DX, BX, CX order.

These word positions assume the selected convention. A wide value may
span several words. The view does not infer a parameter count, create a
source signature or alter another function. See the
[Microsoft Systems Journal on Pascal and C calls](https://www.pcjs.org/documents/books/mspl13/msj/msj1/)
and [Open Watcom C/C++ User's Guide, 16-bit topics](https://downloads.openwatcom.org/ftp/manuals/current/cguideq.pdf#page=78).

A truncated load image, appended payload, overlay, unsupported allocation or
recognized packer marker prevents analysis of the apparent entry point.
Recognized markers include selected LZEXE, PKLITE and EXEPACK forms. This
is a bounded identification check. It cannot recognize every packer. The
loader does not unpack, execute a stub or select an embedded protected-mode
program. See the [MS-DOS EXE file header](https://www.pcjs.org/documents/books/mspl13/msdos/encyclopedia/section2/),
[interrupt services](https://www.pcjs.org/documents/books/mspl13/msdos/encyclopedia/section5/)
and [Intel instruction reference](https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html).

## MOS 6502 and WDC 65C02

```sh
zda firmware select rom.bin --arch 6502 --base 0x8000 --vectors
zda firmware select part.bin --arch 65c02 --base 0xc000 --entry 0xc020
```

The first example assumes a 32 KiB ROM mapped through 0xffff. With
`--vectors`, the last six bytes supply NMI, reset and IRQ/BRK addresses.
Reset must name mapped code. The vector words are marked as data.
Without vectors or explicit entries, the first mapped byte is the entry.
The default base is zero. The 16-bit space cannot wrap across the end.

The decoder distinguishes documented NMOS opcodes from CMOS extensions.
Unsupported bytes stop the path. The lift handles zero-page wrapping,
indexed addressing, the hardware stack, indirect accesses and conditional
branches. Binary ADC and SBC require proof of a clear decimal flag. A
value can cross a branch when every incoming path agrees. Calls and
unknown flag restores invalidate the proof. With an unknown or set D,
`__mos6502_adc`, `__w65c02_sbc` and their counterparts take the byte,
accumulator, carry and D as inputs. The result stays partial. The
reference evaluator handles packed decimal digits and leaves decimal
overflow and invalid-digit results unknown. Only the CMOS part uses
the decimal result to derive N and Z. Asynchronous interrupts and
undocumented operations may leave gaps. The processor references are the
[MOS programming manual](https://www.bitsavers.org/components/mosTechnology/6500-50A_MCS6500pgmManJan76.pdf)
and [W65C02S data sheet](https://www.wdc65xx.com/wdc/documentation/w65c02s.pdf#page=22).

## Intel MCS-51 and Keil C51

```sh
zda firmware select mcu.bin --arch 8051 --base 0 --vectors --store work
zda xrefs BINARY_ID 0x11234 --store work
```

The numeric address identifies both the address space and the offset.

| Space | Base | Example |
| --- | --- | --- |
| CODE | 0 | A call to 0x1234 targets 0x1234 |
| XDATA | 0x10000 | MOVX through a known DPTR of 0x1234 accesses 0x11234 |
| IDATA | 0x20000 | Indirect address 0x90 accesses 0x20090 |
| SFR | 0x30000 | Direct address 0x90 accesses 0x30090 |

Direct addresses below 0x80 reach IDATA. Bit operations refer to their
containing byte. PSW selects the active R0 through R7 bank in internal RAM.
Device reads remain observable. A page for MOVX through R0 or R1 depends
on the board. No page or peripheral model is guessed.

Use repeated `--map OFFSET:CODE:SIZE` to place a common area and one
selected bank. For several Keil banks, supply one common area starting
at CODE zero and one `bank:N:OFFSET:CODE:SIZE:HELPER` map per bank. HELPER
is the **known common CODE address** of that bank's `?B_BANKn` routine.
The following offsets describe a synthetic 192-byte example.

```sh
zda firmware select banked.bin --arch 8051 --map 0:0:64 \
  --map bank:1:64:64:64:0x38 --map bank:2:128:64:64:0x30 --store work
```

Each row of `banks` has its own `binary_id`. Each row of `transfers`
names the originating bank and call site, common trampoline and helper,
destination bank, target and file offset. An ordinary graph never follows
a call into another bank at the same numeric PC. Reopening validates the
saved trampoline bytes. A bounded traversal follows reachable calls to
`MOV DPTR,#target` followed by AJMP or LJMP to a declared helper. Inspect
`coverage.unresolved` and `coverage.truncated` for incomplete traversal.
Other linker arrangements, latch writes and board-specific switch code
are outside this proof. Up to 64 distinct banks share the same CODE
window directly above the common region.

Arithmetic covers DA A and both results of DIV AB. If B may be zero,
the expression keeps an explicit undefined branch. The overflow and
carry results remain distinct from the two potentially undefined bytes.

See the [Intel MCS-51 manual](https://www.keil.com/dd/docs/datashts/intel/ism51.pdf#page=19)
and [Keil's description of BL51 banking](https://www.keil.com/support/docs/1059.htm).
