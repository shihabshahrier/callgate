### Fixed

- A journal failure of one run is told to that run only (#468). Before, whichever run waited for the
  journal next could be told of it: a grant was then not made, a taint not read, or a run not stored,
  because of another run's failure.
- A stored run whose end the journal did not take keeps no answer (#468). The caller still gets its
  answer, and the next resume ends the run and records it. Before, the answer could be kept with no
  end in the journal.
