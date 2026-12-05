# The structured-concurrency pattern

Nearly every parallel stage in swivy — layer scanning, OSV.dev querying,
database building, filesystem walking, matching — follows the exact same
shape, built on `std.Io.Group`:

```zig
const slots = try arena.alloc(TaskSlot, n);
for (slots) |*slot| slot.* = .{ .arena = .init(gpa) };
defer for (slots) |*slot| slot.arena.deinit();

var group: Io.Group = .init;
for (inputs, slots) |input, *slot| {
    spawn(&group, io, taskFn, .{ io, input, slot });
}
try group.await(io);

// Now, serially, in the parent: check each slot.err, then merge results.
```

Every task:

1. **Owns one slot exclusively.** No two tasks ever write to the same
   memory; there is nothing to lock.
2. **Allocates from its own arena**, freed in bulk when the stage is done
   — no shared allocator, no per-allocation lock, no reference counting.
3. **Reports failure through its slot**, never by throwing across the
   `await` boundary — the parent decides, after every task has finished,
   whether a failure is fatal to the whole stage.

The parent merges results **only after `await`**, in a single-threaded
pass — this is the one place ordering matters (for example, applying layer
whiteouts in manifest order), and it's exactly where the codebase puts it:
never inside a concurrent task.

## Why this, and not a shared queue or a lock

A work-stealing queue or a mutex-guarded shared structure would work too,
and be less code. The reason swivy doesn't use one is Constitution Principle
II: *shared mutable state guarded by locks is a last resort and must be
justified in the plan.* In practice this has a concrete payoff — it's what
lets the local vulnerability database's match path run with **zero locks,
zero atomics, and zero allocation**, across any number of concurrent tasks
in one process and any number of swivy processes on one host at once,
including while another process is publishing a database update. That
property doesn't hold if any of match's code path ever touches a shared
mutable structure, so the slot-per-task discipline is applied everywhere,
even where the payoff is smaller (a single-image scan's layer count).

## Where you'll see it

- `src/scanner.zig` — one task per image layer, one task per OSV.dev query
  chunk.
- `src/fswalk.zig` — one task per filesystem subtree shard.
- `src/db/update.zig` — one task per parsed advisory slice, one task per
  built shard.
- `src/db/match.zig` — one task per contiguous range of the routed,
  counting-sorted package inventory.
- `src/osv.zig` — one task per still-paginating OSV.dev query, per
  pagination round.

Reading any one of these is a reasonable way to understand the pattern
well enough to extend it — they're all the same shape.
