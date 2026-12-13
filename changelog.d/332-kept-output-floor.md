### Security

- A kept output (a script's output, a `call_tool` result, or a direct result in hybrid) now
  carries the conversation floor its run was decided with, beside the run's own taint, and
  `callgate.read_output` adds it to the reading run, from any conversation and on every page
  (#332). A script written by a tainted conversation's model no longer hands untainted output to
  another conversation. An approval request in the reading run says such a label came from the
  printing run's conversation, naming no tool, and records keep it as
  `{"label", "from": "conversation"}`.
