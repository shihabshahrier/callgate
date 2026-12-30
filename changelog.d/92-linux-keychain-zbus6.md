### Security

- The Linux keychain backend uses zbus 6.10 through `secret-service` 6.0. zbus
  5.19.0 let another program on the session bus end callgate's connection to
  the keychain, or make it use up memory (RUSTSEC-2026-0724, RUSTSEC-2026-0740,
  RUSTSEC-2026-0741). Secrets that are already stored are read as before. (#92)
