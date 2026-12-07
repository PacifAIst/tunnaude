# Snake sample: Tunnaude end to end

A tiny project to try Tunnaude with: four 16×16 sprites and a complete snake game that loads them.
Everything here runs locally without Claude.

| File | What it is |
|---|---|
| `art/head.png`, `body.png`, `apple.png`, `wall.png` | The sprites, 110–160 bytes each |
| `make_art.py` | Regenerates the sprites (standard library only, identical pixels; file bytes can differ on zlib-ng Python builds) |
| `snake.py` | The game: turtle + tkinter, no installs |
| `verify.py` | Checks each sprite, and prints which transfer path it takes today and once native transfer arrives |

## Run it locally (no Claude)

```sh
python make_art.py       # optional: regenerate art/
python verify.py         # sizes + transfer path per file
python snake.py --test   # rules check, no window needed
python snake.py          # play: arrows/WASD, P pause, R restart, Esc quit
```
`snake.py` needs tkinter with Tk 8.6 (for PNG). The python.org installers for Windows and macOS
include it; on Debian/Ubuntu run `sudo apt install python3-tk`. If Tk can't read the PNGs, the game
draws coloured squares instead.

## Run the workflow with Claude

1. **Make the sample reachable.** Claude only sees the folder you shared during `setup`. Paths in
   your prompt start inside that folder. You can do either of these:
   * **Share this folder itself** (simplest for a first test): answer `setup`'s folder question with
     the path of `sample/snake`. The sprites are then at `art/`.
   * **Copy it into your shared folder**, so it ends up as `<shared folder>/sample/snake/art/...`.
     The sprites are then at `sample/snake/art/`.
2. **Check the files:** `python verify.py --config <tunnaude folder>/config.json`. With the default
   settings every sprite prints
   `art/head.png (0.1 KB, 16x16) → Base64 fallback today; native FT when available`.
3. **Ask Claude** (Tunnaude switched on in the chat). If you shared this folder itself:
   *"Read the art files in art/, then generate a snake game that uses them. Save it as my_snake.py."*
   If you copied it, write `sample/snake/art/` and `sample/snake/my_snake.py` instead. A new file
   name keeps the reference `snake.py` as it is.
4. **Run the game yourself:** `python my_snake.py` in the folder where Claude saved it. Claude can
   read and write files through Tunnaude, but it can't run programs on your computer.

**Tested on claude.ai on 7 December 2026**, sharing this folder itself. Claude called
`directory_tree`, then `read_image` on all four sprites, read `make_art.py` and this README, and
saved `my_snake.py` with `write_text_file`. It didn't touch `snake.py`. The game it wrote loaded all
four PNGs, rotated the head sprite for each direction, and played, paused and restarted correctly.

What Claude does with Tunnaude's tools:

* **`directory_tree`, `list_directory` or `search_files`** to find the PNGs.
* **`read_image`** on each PNG. This is how Claude *sees* the sprites (a normal MCP image block).
  It is not a file transfer and works the same everywhere.
* **`get_file`**, only if it wants the raw bytes, for example to embed the sprites inside a
  single-file game. On claude.ai today that always comes back as **Base64** (at most 1 MiB), because
  claude.ai doesn't offer native file transfer to custom connectors (checked 2026-12-07). Whether
  claude.ai passes that Base64 resource on to Claude's own code sandbox is outside Tunnaude's control
  and untested. You don't need it here: `snake.py` loads the PNGs from `art/` at runtime.
* **`write_text_file`** to save the game under the name you asked for. Claude asks before using
  write tools, unless you chose *Allow always*. If you'd rather not allow writes, copy the code from
  the chat into a file yourself.

The `snake.py` in this folder is a reference for what a good answer looks like
(`python snake.py --test` checks its rules without opening a window).

## Honest limits

* The sprites are deliberately tiny, so they fit today's Base64 path with lots of room. Art larger
  than 1 MiB won't reach Claude through `get_file` on claude.ai today: `verify.py` flags it as
  "too large for fallback". Use smaller files or copy them by hand.
* "Native FT when available" means: if a client declares the experimental MCP file-transfer extension
  (`io.modelcontextprotocol/files`, not ratified), Tunnaude switches to it per call, with no change
  on your side. That path has only been tested against Tunnaude's own imitation of Claude.
