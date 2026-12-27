# Findings: Phoenix Wright: Ace Attorney (USA, AGYE rev 0)

SHA-1 `0631d0cd418ac4f1cbc387a85303c8ad8b104d58`.

## Code layout

| Module | RAM | Size | Notes |
|---|---|---|---|
| ARM9 | `0x02000000`, entry `0x02000800` | `0xCCEF8` | uncompressed, no overlays |
| ITCM | `0x01FF8000` | `0x14E0` | autoload |
| DTCM | `0x027C0000` | `0xC60` | autoload |
| BSS | `0x020CADA0`-`0x02321A80` | | |
| ARM7 | `0x02380000` | `0x26F28` | not analysed |

SDK version word: `0x02017530`. Game code is ARM, not Thumb. The string
`[SDK+MEI:libASR_V1_0_2-RC1]` and `english/`, `japanese/` belong to the speech
recognition library.

## Relationship to the GBA game

The DS game is a port of the GBA engine that `atasro2/pwaa1` decompiles.

- `0x020B3F98`: script command table, 128 entries. The GBA has 96. Entries that
  share a handler match exactly: `{02,07,0A,2D}` and `{15,45}`.
- `0x020B3B2C`: game process table, 15 entries, as on GBA. Processes that share
  a GBA source file appear in exactly reversed address order.
- **Functions are laid out in reverse source order within a file.** Use this to
  find file boundaries and to predict the next function.
- `ScriptContext.scriptPtr` is at `+0x0C`, `textColor` at `+0x50`.

## Containers

`mes_all.bin` and the parts of `data.bin` use `u32 count; {u32 offset, u32 size}[count]`.

- `mes_all.bin`: 37 pairs of (common block, identical every time; LZ10 script).
- `data.bin`: many such archives back to back, entries LZ10 (`0x10`) or RLE
  (`0x30`). There is no master index in the file. `0x02020A60` references its
  name. Some regions are not archives and are not identified yet.
- `sound_data.sdat`: standard Nitro sound archive.

## Script format

`u32 count; u32 table[count]`, then u16 code. The table holds ascending section
offsets, then jump labels `offset | section << 16` used by commands 35/36.
Values below `0x80` are commands, the rest are glyphs. Operand counts are in
`tools/aa1ds.py`. `aa1ds.py check` parses all 37 scripts with no errors and
confirms all 272 labels hit an instruction.

## Round trip

`dsd rom build` output differs from the original in 6 bytes: the secure area
CRC (needs an ARM7 BIOS dump), the header CRC that depends on it, and the FAT
entry of the empty file `japanese/phn.bin`. Code and file contents match.

## Sequels (USA, first survey)

All are uncompressed, have no overlays, and use the same archive and script
containers. The script table was found by its handler-sharing pattern.

| Game | Code | SHA-1 | ARM9 size | SDK word | Script table | Scripts |
|---|---|---|---|---|---|---|
| Phoenix Wright | AGYE | `0631d0cd418ac4f1cbc387a85303c8ad8b104d58` | `0xCCEF8` | `0x02017530` | `0x020B3F98` (128) | 37 |
| Justice for All | A2GE | `51ee2dde4adbd112e17780b4e5c8637ce5383418` | `0xA6A38` | `0x03017532` | `0x02094F94` (128) | 46 |
| Trials and Tribulations | YG3E | `ebb295bf6d0cdcba494a53531c89ac9a1369819a` | `0xB9258` | `0x03017534` | `0x020ABE50` (128) | 86 |
| Apollo Justice | AGCE | `e76b2ccc4143f53847738c9aea434d63f2f836db` | `0xE9FD8` | `0x03027532` | `0x020BA80C` or `0x020DD238`, unconfirmed | 113 |

Every script in all four decompresses. The sequels use commands that Phoenix
Wright stubs out (`4F`-`54` and others), so their operand counts still have to
be read from each game's handlers.
