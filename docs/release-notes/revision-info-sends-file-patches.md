---
type: breaking
---

- `lore-capi`: `lore_revision_info_args_t` gains `file_diff`, `context_lines`, `ignore_whitespace_eol` and
  `ignore_whitespace_inline`. With `file_diff` set, `lore_revision_info` sends, after the revision's other events, the
  `LORE_EVENT_FILE_DIFF` event of each file the revision changes from its first parent that has a patch, carrying the
  patch `lore_revision_diff` gives for the file from the first parent to the revision. A root revision's patches are
  from the empty revision, so each of its files is patched as added. The other three fields mean what they mean in
  `lore_file_diff_args_t`. The struct grows by the fields: a caller compiled against an earlier `lore.h`, and each
  language binding, rebuilds against the new layout. A zeroed struct sends no patches, as before.
- `lore-client`: `lore revision info` takes `--file-diff`, which prints after the revision the patch of each file it
  changes from its first parent, as `lore revision diff --file-diff` prints it, and the display flags `-U`/`--context`,
  `--ignore-space-at-eol` and `--ignore-space-change`, accepted only with `--file-diff`. With `--file-diff`, its output
  pages as `lore revision diff` does.
