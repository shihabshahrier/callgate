### Fixed

- **A run still live when another resume takes it over decides and sends nothing more**
  (APP-006, #544). A script or a call that waited for a person could stall past the time
  its stored run is held for it. A resume then took the run, in the same callgate or
  another one on the same store, and the first could still have its next call allowed and
  sent, beside the resume's. Each record of a run is now stored only while the run's row is
  still the one its own runner stored or claimed, and a call is sent only once its decision
  is stored. The first then answers as a resume does whose run was taken over.
