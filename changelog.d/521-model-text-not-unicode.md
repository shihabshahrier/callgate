### Fixed

- `bench run`: a lone surrogate in a model's tool call (a `\ud800` escape in the provider's
  JSON, which UTF-8 cannot hold) no longer ends the attempt in a traceback (BEN-001). The call
  is not sent, and the model gets the runner's tool error, with the text shown escaped and
  cut. The attempt goes on, and the record counts the call in `calls_not_unicode`. The model's
  text, the provider's body and the turn the runner sends back keep each lone surrogate as its
  escape, so every transcript the runner writes is UTF-8 and `bench report` reads it.
