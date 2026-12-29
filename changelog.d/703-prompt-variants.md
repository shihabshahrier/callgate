### Added

- Prompt variants (#703, DX-004): `[expose] prompt` chooses the texts that describe callgate's
  own tools to a model. `default` is the text of before, unchanged. `compact` says the same in
  under half of the bytes; it is not measured yet, so a released callgate refuses it, and only
  a build with the feature `unmeasured-prompts` takes it. A variant changes no tool, decision,
  answer or journal record. `serve`'s start line and `callgate doctor` name the variant.
