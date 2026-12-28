### Fixed

- The store's own grant writes could keep a checkpoint's count pending and put off
  the restart of the WAL until a later write (JRN-001, #618). They now take
  turns with the store's other writes. No record was lost or wrong.
