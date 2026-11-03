# Recorded provider exchanges

Responses in the shape each provider's API returns them, for the fake
provider in `../fakes.py` (BEN-001, #142). No test reaches a real provider.

- `anthropic/`: the Messages API (`POST /v1/messages`).
- `openai-compatible/`: the Chat Completions API (`POST /chat/completions`
  under the round's `base_url`), as OpenAI and OpenRouter return it.

Each file is `{"status", "headers", "body"}`. The fake replaces these
placeholder strings when it serves a response:

| Placeholder | Becomes |
|---|---|
| `"{{model}}"` | the model id the request named |
| `"{{id}}"` | a fresh id for the tool call |
| `"{{name}}"` | the tool the fake model calls |
| `"{{arguments}}"` | its arguments, as an object |
| `"{{arguments_json}}"` | its arguments, as a JSON string (OpenAI's form) |
| `"{{text}}"` | the fake model's text |
| `"{{input_tokens}}"`, `"{{output_tokens}}"`, `"{{total_tokens}}"` | the usage the fake reports, as integers |
