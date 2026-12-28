### Added

- The store says which format it has, and callgate refuses a store of a newer format than it
  reads (#531, JRN-001): `serve` exits before it answers `initialize`, every other command that
  opens the store fails with the new code `store_newer`, and `doctor` fails its `config` check.
  The message names the store and both formats, and nothing in the store is read or changed,
  except that SQLite undoes a write a kill had cut off. A
  store made before this is format 1, and is stamped when a command next opens it to write.
