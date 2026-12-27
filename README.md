# Ace Attorney DS decompilation

Work in progress. Goal: decompile the Nintendo DS Ace Attorney games to C,
starting with *Phoenix Wright: Ace Attorney* (USA), then use that code as the
base for native ports.

No game data is included. You need your own ROM
(SHA-1 `0631d0cd418ac4f1cbc387a85303c8ad8b104d58`).

## Setup

Put [ds-decomp](https://github.com/AetiasHax/ds-decomp) 0.12.1 at
`tools/bin/dsd`. aarch64 Linux has no release binary, so build it there with
`cargo build --release`. Then:

```sh
ROM="Phoenix Wright - Ace Attorney (USA).nds"
python3 tools/aa1ds.py check "$ROM"      # verify the ROM and script format
python3 tools/aa1ds.py extract "$ROM"    # -> extract/
python3 tools/aa1ds.py scripts "$ROM"    # -> extract/scripts/*.txt
tools/bin/dsd rom extract --rom "$ROM" --output-path extract/rom
tools/bin/dsd dis --config-path config/usa/arm9/config.yaml --asm-path build/usa/asm
```

`config/usa/` was generated once with `dsd init --allow-unknown-function-calls`
and `tools/name_symbols.py`. The flag is needed because `dsd` cannot parse the
runtime's hand-written double divide at `0x020162A0`.
Edit it by hand from now on; running `init` again would discard names.

See `docs/findings.md` for what is known about the game.

## Reference

[atasro2/pwaa1](https://github.com/atasro2/pwaa1) and
[pwaa2](https://github.com/atasro2/pwaa2) decompile the GBA originals. They have
no license file, so use them as reference and do not copy code from them
without the author's permission.
