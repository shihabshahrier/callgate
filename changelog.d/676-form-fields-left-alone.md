### Fixed

- The MCP channel's answer form (APP-005, #676): an `approve` or a `deny` that also sends the grant
  fields a person left alone is no longer refused. Only the empty string is a field left alone:
  `scope: ""`, `expires: ""` and `items: ""` read as absent; with `approve` or `deny`, an offered
  `scope` is not read; a typed `expires` or `items` is still refused. With `grant`, an empty
  `expires` means no expiry. The terminal and the callback are unchanged.
- A 2025-era client whose answer callgate read and refused is asked once more, while the call
  waits and the request is pending, with the reason first: one of a closed list of callgate's own
  texts, never a part of the answer. Before, the request was lost without a word.
- A plan's request shows no `keep.<key>` box (#779): a plan's item takes its whole offer, and a
  `keep.<key>` in an answer to it is refused as a key the form does not have.
