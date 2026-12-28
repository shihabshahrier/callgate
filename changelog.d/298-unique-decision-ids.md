### Fixed

- Decision ids are unique within a journal: `dec_<instance>_<n>`, with an
  instance of 80 random bits per `serve` process. Before, every process
  numbered `dec_1`, `dec_2`, …, so restarts, two processes on one store and a
  resumed run repeated ids. Journals with the old `dec_<n>` ids still read.
