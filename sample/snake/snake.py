#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
Snake - a complete, runnable game that draws its sprites from art/*.png (standard library only:
turtle + tkinter; PNG needs Tk 8.6, which python.org installers ship; on Debian/Ubuntu install
`python3-tk`).

    python snake.py              play: arrows or WASD to steer, P pause, R restart, Esc quit
    python snake.py --test       headless check of the game rules (no window, no Tk needed)
    python snake.py --smoke 40   open the window, run 40 autopilot ticks, close (for CI under Xvfb)
    python snake.py --art DIR    use sprites from another folder
"""
from __future__ import annotations

import argparse
import random
import sys
from collections import deque
from pathlib import Path

GRID = 20          # cells per side, the outer ring is wall
SCALE = 2          # 16x16 sprites drawn at 32x32
SPRITE = 16
CELL = SPRITE * SCALE
DIRS = {"Up": (0, -1), "Down": (0, 1), "Left": (-1, 0), "Right": (1, 0),
        "w": (0, -1), "s": (0, 1), "a": (-1, 0), "d": (1, 0)}


# ---------------------------------------------------------------------------------------------
# Rules (no GUI imports, so they can be tested headless)
# ---------------------------------------------------------------------------------------------
class SnakeGame:
    def __init__(self, size: int = GRID, seed: int | None = None):
        self.size, self.rng = size, random.Random(seed)
        self.walls = {(x, y) for x in range(size) for y in range(size)
                      if x in (0, size - 1) or y in (0, size - 1)}
        self.reset()

    def reset(self) -> None:
        mid = self.size // 2
        self.snake: deque[tuple[int, int]] = deque([(mid, mid), (mid - 1, mid), (mid - 2, mid)])  # head first
        self.direction = self.pending = (1, 0)
        self.score, self.alive = 0, True
        self.apple = self._free_cell()

    def _free_cell(self) -> tuple[int, int] | None:
        free = [(x, y) for x in range(1, self.size - 1) for y in range(1, self.size - 1)
                if (x, y) not in self.snake]
        return self.rng.choice(free) if free else None

    def turn(self, d: tuple[int, int]) -> None:
        if (d[0] + self.direction[0], d[1] + self.direction[1]) != (0, 0):   # no instant reversal
            self.pending = d

    def step(self) -> None:
        if not self.alive:
            return
        self.direction = self.pending
        hx, hy = self.snake[0]
        new = (hx + self.direction[0], hy + self.direction[1])
        grows = new == self.apple
        body = list(self.snake) if grows else list(self.snake)[:-1]   # the tail moves away unless growing
        if new in self.walls or new in body:
            self.alive = False
            return
        self.snake.appendleft(new)
        if grows:
            self.score += 1
            self.apple = self._free_cell()
            if self.apple is None:          # board full: you win
                self.alive = False
        else:
            self.snake.pop()

    def autopilot(self) -> None:
        """Greedy move toward the apple that avoids an immediate crash (used by --smoke)."""
        hx, hy = self.snake[0]
        ax, ay = self.apple or (hx, hy)
        options = sorted(set(DIRS.values()), key=lambda d: abs(hx + d[0] - ax) + abs(hy + d[1] - ay))
        body = set(list(self.snake)[:-1])
        for d in options:
            nxt = (hx + d[0], hy + d[1])
            if (d[0] + self.direction[0], d[1] + self.direction[1]) != (0, 0) and nxt not in self.walls \
                    and nxt not in body:
                self.turn(d)
                return


def self_test() -> int:
    g = SnakeGame(seed=1)
    assert len(g.snake) == 3 and g.alive
    g.apple = (g.snake[0][0] + 1, g.snake[0][1])
    g.step()
    assert g.score == 1 and len(g.snake) == 4, "eating grows the snake"
    g.turn((-1, 0))
    assert g.pending == (1, 0), "reversal is ignored"
    g.apple = (1, 1)
    for _ in range(GRID):
        g.step()
    assert not g.alive, "running into the wall ends the game"
    g.reset()
    assert g.alive and g.score == 0
    g.snake = deque([(5, 5), (6, 5), (6, 6), (5, 6), (4, 6)])
    g.direction = g.pending = (0, 1)        # moving down into its own body at (5, 6)
    g.apple = (1, 1)
    g.step()
    assert not g.alive, "biting yourself ends the game"
    g.reset()
    g.snake = deque([(5, 5), (5, 6), (6, 6), (6, 5)])   # tail at (6,5) moves away this tick
    g.direction = g.pending = (1, 0)
    g.apple = (1, 1)
    g.step()
    assert g.alive, "moving into the cell the tail just left is legal"
    played = SnakeGame(seed=7)
    for _ in range(500):
        played.autopilot()
        played.step()
        if not played.alive:
            break
    print(f"rules OK (autopilot reached score {played.score})")
    return 0


# ---------------------------------------------------------------------------------------------
# GUI (turtle on tkinter)
# ---------------------------------------------------------------------------------------------
def load_shapes(screen, art: Path) -> bool:
    """Register head/body/apple/wall as image shapes from PNGs; fall back to squares if Tk can't read PNG."""
    import tkinter
    import turtle
    colours = {"head": "#3cb34b", "body": "#2d913c", "apple": "#d62828", "wall": "#a54b2d"}
    keep = []
    try:
        for name in colours:
            img = tkinter.PhotoImage(file=str(art / f"{name}.png"), master=screen.getcanvas())
            keep.append(img)
            screen.register_shape(name, turtle.Shape("image", img.zoom(SCALE)))
            if name == "head":                   # head.png faces up; derive the other 3 directions
                for d, img_d in rotations(img, screen.getcanvas()).items():
                    keep.append(img_d)
                    screen.register_shape(f"head-{d}", turtle.Shape("image", img_d.zoom(SCALE)))
        screen._tunnaude_images = keep           # keep references so Tk doesn't drop them
        return True
    except (tkinter.TclError, OSError) as e:
        print(f"note: couldn't load PNG sprites ({e}); drawing coloured squares instead", file=sys.stderr)
        h = CELL / 2 - 1
        for name, col in colours.items():
            shape = turtle.Shape("compound")
            shape.addcomponent(((-h, -h), (-h, h), (h, h), (h, -h)), col, col)
            screen.register_shape(name, shape)
            if name == "head":
                for d in ("up", "right", "down", "left"):
                    screen.register_shape(f"head-{d}", shape)
        return False


def rotations(img, master) -> dict:
    """Rotate a square PhotoImage to the 4 directions, keeping transparency (pure Tk, no Pillow)."""
    import tkinter
    n = img.width()
    maps = {"up": lambda x, y: (x, y), "right": lambda x, y: (n - 1 - y, x),
            "down": lambda x, y: (n - 1 - x, n - 1 - y), "left": lambda x, y: (y, n - 1 - x)}
    out = {}
    for d, f in maps.items():
        r = tkinter.PhotoImage(width=n, height=n, master=master)
        for y in range(n):
            for x in range(n):
                if not img.transparency_get(x, y):
                    r.put("#%02x%02x%02x" % tuple(img.get(x, y)[:3]), to=f(x, y))
        out[d] = r
    return out


def run(art: Path, smoke: int = 0) -> int:
    import turtle
    side = GRID * CELL
    screen = turtle.Screen()
    screen.title("Snake - Tunnaude sample")
    screen.setup(side + 40, side + 80)
    screen.bgcolor("#1b1a18")
    screen.tracer(0)
    sprites = load_shapes(screen, art)

    def pos(cell):
        x, y = cell
        return (-side / 2 + x * CELL + CELL / 2, side / 2 - y * CELL - CELL / 2)

    def pen(shape: str):
        t = turtle.Turtle(shape=shape, visible=False)
        t.penup()
        return t

    game = SnakeGame()
    walls, body, head, apple = pen("wall"), pen("body"), pen("head"), pen("apple")
    text = turtle.Turtle(visible=False)
    text.penup()
    text.color("#efece6")
    for c in game.walls:
        walls.goto(pos(c))
        walls.stamp()
    state = {"paused": False, "ticks": 0}

    def draw() -> None:
        body.clearstamps()
        head.clearstamps()
        for c in list(game.snake)[1:]:
            body.goto(pos(c))
            body.stamp()
        head.shape("head-" + {(0, -1): "up", (1, 0): "right", (0, 1): "down", (-1, 0): "left"}[game.direction])
        head.goto(pos(game.snake[0]))
        head.stamp()
        if game.apple:
            apple.goto(pos(game.apple))
            apple.showturtle()
        else:
            apple.hideturtle()
        text.clear()
        text.goto(-side / 2, side / 2 + 8)
        msg = f"Score {game.score}   arrows/WASD move  P pause  R restart  Esc quit"
        if not game.alive:
            msg = f"Game over - score {game.score}.  Press R to play again."
        elif state["paused"]:
            msg = "Paused - press P"
        text.write(msg, font=("Arial", 13, "normal"))
        screen.update()

    def tick() -> None:
        if smoke:
            game.autopilot()
        if not state["paused"]:
            game.step()
        draw()
        state["ticks"] += 1
        if smoke and state["ticks"] >= smoke:
            print(f"smoke run OK: {state['ticks']} ticks, score {game.score}, sprites={'png' if sprites else 'fallback'}")
            screen.bye()
            return
        delay = max(60, 140 - game.score * 4)
        screen.ontimer(tick, delay)

    def restart() -> None:
        game.reset()
        state["paused"] = False

    def toggle_pause() -> None:
        state["paused"] = not state["paused"]

    for key, d in DIRS.items():
        screen.onkeypress(lambda d=d: game.turn(d), key)
        if len(key) == 1:
            screen.onkeypress(lambda d=d: game.turn(d), key.upper())
    screen.onkeypress(toggle_pause, "p")
    screen.onkeypress(restart, "r")
    screen.onkeypress(screen.bye, "Escape")
    screen.listen()
    draw()
    screen.ontimer(tick, 300)
    try:
        turtle.mainloop()
    except turtle.Terminator:
        pass
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--art", default=str(Path(__file__).resolve().parent / "art"))
    ap.add_argument("--test", action="store_true", help="headless rules check")
    ap.add_argument("--smoke", type=int, default=0, metavar="TICKS", help="autopilot run, then exit")
    a = ap.parse_args()
    if a.test:
        return self_test()
    try:
        import tkinter  # noqa: F401
    except ImportError:
        print("This game needs tkinter. On Debian/Ubuntu: sudo apt install python3-tk "
              "(python.org installers for Windows/macOS include it).", file=sys.stderr)
        return 1
    return run(Path(a.art), a.smoke)


if __name__ == "__main__":
    sys.exit(main())
