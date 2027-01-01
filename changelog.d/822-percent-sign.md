### Changed

- The protected-path check (GAT-002) costs less on text that holds a `%` or a protected
  directory's last component, as source code does, with no change of answer (#822). A `%` that
  decodes to nothing no longer makes the check resolve paths, a form is read for directories only
  if it holds such a name as written or decoded, and only the parts of a text around a name or an
  escape are read as paths, each once.
