# ShellKrypt: Changelog

## [ShellKrypt 0.0.34] - 02/01/2027

### Initialize and verify vault database schema version 2

- Create all seven vault tables and the encrypted metadata record in one transaction before publishing the new vault file.
- Verify the supported public schema version before unlock, then match the encrypted schema version and vault ID. Keep the `SKVAULT1` container and staged password-change flow.
- Remove schema creation and table probes from the login, card, and TOTP stores.
- Make item lifecycle rows the parent of payloads and version vectors so tombstones retain their counters after payload removal.
- Store version components under `actor_id` and enforce positive signed 64-bit integer counters and UUIDv4 identifiers.
- Cover schema integrity, unsupported files, failed initialization and writes, and password changes with regression tests.

## [ShellKrypt 0.0.33] - 02/01/2027

### Protect vault file access with owned sessions

- Keep SQLCipher connections inside disposable vault sessions and serialize record operations through the session.
- Identify physical vault files and coordinate access across processes on Linux and Android.
- Serve metadata from open sessions and block competing opens, password changes, and deletion while a vault is in use.
- Preserve staged password-change verification and cover SQLite locking, alias paths, and session cleanup with regression tests.

## [ShellKrypt 0.0.32] - 30/12/2026

### Track local vault revisions by device

- Share persistent device identity storage between Android and desktop.
- Keep Android device identities out of system backups and device transfers.
- Store per-device version counters for login, card, and TOTP records in the same SQLite transaction as each change.
- Start new records at version 1 and increment only the editing device’s counter when a record changes.
- Add regression coverage for concurrent identity initialization, unchanged saves, failed writes, and independent device counters.

## [ShellKrypt 0.0.31] - 30/12/2026

### Add master password changes for Android vaults

- Add a Change Master Password form to the Android unlock screen with current password verification and new password confirmation.
- Rewrap the existing Vault Key with a fresh Argon2id salt while preserving the vault ID, KDF settings, and encrypted database.
- Verify the staged vault with the new password before replacing the original file.
- Add regression coverage for incorrect passwords, failed vault verification, and preservation of encrypted records.

## [ShellKrypt 0.0.30] - 30/12/2026

### Centralize vault creation defaults and record validation

- Share Argon2id defaults between Android and desktop through VaultFile.Create.
- Normalize login websites on insert and update, and reuse the same method in the Android form.
- Validate positive card expiry years in VaultCardStore while allowing the field to be empty.
- Extend tests for website normalization and invalid expiry years.

## [ShellKrypt 0.0.29] - 27/12/2026

### Move vault file deletion into the shared Vault library

- Add VaultFile.Delete to validate the path and delete the .skvault file.
- Route Android’s vault deletion through the shared method.
- Preserve the confirmation, error handling, and vault list refresh flow.

## [ShellKrypt 0.0.28] - 15/12/2026

### Add login password controls and validate card details

- Add a Show/Hide control and mask passwords when opening a login.
- Support configurable password length and character groups, with
  24 characters as the default.
- Show a non-blocking warning when a card number fails the Luhn check.
- Validate optional PINs and security codes before saving. Accept
  4–12 digits for PINs and 3 or 4 digits for security codes.
- Test password generation options, Luhn validation, and card field
  boundaries, including preservation of leading zeroes.

## [ShellKrypt 0.0.27] - 12/12/2026

### Add login, card, and TOTP records to Android vaults

- Create, list, and open login, card, and TOTP records in encrypted
  .skvault files using shared item metadata and type-specific tables.
- Display record UUIDs and creation times in the details view. Store
  timestamps in UTC and display them in the device's local time zone.
- Add an optional username and a 24-character password generator to
  the login form.
- Complete website addresses with HTTPS when no scheme is supplied.
  Preserve explicit HTTP and HTTPS addresses.
- Generate TOTP codes from Base32 secrets and show a countdown until
  the next code.
- Save login-linked TOTP as an independent record with its own UUID.
  Commit the OTP and its login link in the same transaction.
- Add confirmed vault deletion to the Android vault list and wait for
  pending database connections to close before enabling list actions.
- Enable SQLite foreign keys and test record persistence, TOTP output
  against RFC 6238 vectors, and rollback of failed login and OTP writes.
- Pass the xUnit cancellation token to the concurrent registry test.

## [ShellKrypt 0.0.26] - 12/12/2026

### Add Android support for creating, listing, and unlocking encrypted vaults

- Add the Avalonia Android project and connect it to ShellKrypt.Vault.
- Integrate SQLCipher for Android and build the shared native vault VFS
  for the x86_64 emulator.
- Create encrypted .skvault files in app-private storage after validating
  the vault name and master password confirmation.
- Reload saved vaults on startup and display their names and descriptions
  from the public headers.
- Unlock vaults with the master password and close the database connection
  when the user locks the vault or the app moves to the background.
- Update CBOR, SkiaSharp, and AndroidX SQLite dependencies, enforce a
  minimum SQLite runtime version, and update third-party notices.

## [ShellKrypt 0.0.25] - 10/12/2026

### Connect the Create Vault form to encrypted vault creation

- Validate the vault name and master password confirmation before opening
  the system save dialog.
- Create an encrypted .skvault file at the selected path without
  overwriting an existing file.
- Register the new vault in vaults.json and refresh the vault list.
- Preserve the vault file if registration fails and let the user retry
  registration from the same screen.
- Serialize registry writes to prevent concurrent registrations from
  dropping entries and make identical retries idempotent.
- Share the Linux SQLCipher VFS build target between the desktop and
  test projects.
- Add a test for concurrent registrations and duplicate retries.

## [ShellKrypt 0.0.24] - 04/12/2026

### Complete the split-panel vault creation layout

- Reuse VaultDetailsView for the existing vault summary and the new vault form.
- Show the selected vault’s name and description and hide empty descriptions.
- Add blank name and multiline description fields beside the master password form.
- Share the 300 ms staggered panel transition across selection, creation, and back navigation.
- Guard delayed transitions so an earlier navigation cannot replace the current details panel.

## [ShellKrypt 0.0.23] - 03/12/2026

### Load registered vaults and add the vault creation panel

- Load vault paths and IDs from vaults.json, and read names and descriptions from public .skvault headers.
- Show empty and unreadable registry states, and prevent selection of unavailable vaults or entries with mismatched IDs.
- Pass the registry entry with each valid vault selection and provide sample entries for the XAML preview.
- Open the creation panel from the locked vault list and reload the list when navigating back.
- Add masked password and confirmation fields with a shared visibility toggle and a visual Create Vault button.

## [ShellKrypt 0.0.22] - 03/12/2026

### Create encrypted vaults and refine vault selection transitions

- Generate a random Vault Key and Argon2id salt when creating a .skvault file.
- Write the public header and initialize the encrypted database with the same vault ID.
- Build the vault in a temporary file, move it into place without overwriting an existing file, and clean up temporary files.
- Test reopening a newly created vault and preserving an existing vault when creation fails.
- Pass the selected vault to the details view and provide sample data for the XAML preview.
- Use 600 ms sine easing and allow subpixel text positioning during locked-view transitions.

## [ShellKrypt 0.0.21] - 02/12/2026

### Unlock .skvault files and verify vault identity

- Initialize the encrypted vault_metadata table and store the vault ID as a 16-byte UUIDv4 in a single transaction.
- Read and validate the stored vault ID, rejecting missing, malformed, or multiple entries.
- Read V1 public metadata, unwrap the Vault Key with the master password, and derive the SQLCipher key.
- Open the encrypted database through the ShellKrypt VFS and reject mismatched header and database IDs.
- Clear temporary key material after use and close the database connection if identity validation fails.
- Test vault ID persistence, rejection of multiple IDs, and unlock with matching and mismatched IDs.
- Build the native VFS into the Linux test output directory so the suite runs with plain dotnet test.

## [ShellKrypt 0.0.20] - 30/11/2026

### Add a native SQLite VFS for .skvault files

- Map main database reads, writes, and truncation past the 4096-byte public header.
- Report the database size without the header and keep journal offsets unchanged.
- Check the SKVAULT1 signature before opening the database through the custom VFS.
- Register the shellkrypt VFS from C# when requested and preserve SQLite's default VFS.
- Test writing and reopening a SQLCipher database in a .skvault file while preserving the public header byte for byte.

## [ShellKrypt 0.0.19] - 23/11/2026

### Connect password-protected vault keys to SQLCipher storage

- Add password-based vault key wrapping and unwrapping, and clear the temporary KEK after each operation.
- Test recovering the original vault key with the password and metadata read from a .skvault header.
- Add SQLitePCLRaw.provider.sqlcipher 3.0.5 and detect the installed native SQLCipher version.
- Open databases with a 32-byte raw key and verify access by reading the schema.
- Test reopening a saved database with the correct key and rejecting a different key.

## [ShellKrypt 0.0.18] - 23/11/2026

### Derive vault wrapping keys from passwords with Argon2id

- Add BouncyCastle.Cryptography 2.7.0 and document its third-party licenses.
- Derive 32 bytes with Argon2id v1.3 using the salt, memory cost, iteration count, and parallelism stored in the vault header.
- Enforce memory, iteration, and parallelism limits before starting Argon2id.
- Derive the KEK with HKDF-SHA-256 and clear the intermediate Argon2id output.
- Verify both the Argon2id output and the final KEK against OpenSSL test vectors.

## [ShellKrypt 0.0.17] - 23/11/2026

### Add vault key wrapping and HKDF key derivation

- Wrap and unwrap 32-byte vault keys using .NET 10 AES-256-KWP.
- Validate key lengths and clear the recovered bytes if the unwrapped key has an unexpected size.
- Derive the KEK and SQLCipher key with HKDF-SHA-256 using separate, fixed V1 labels.
- Verify both derivations against fixed test vectors and test unwrapping with matching and incorrect keys.

## [ShellKrypt 0.0.16] - 23/11/2026

### Validate V1 vault metadata on read and write

- Report CBOR decoding failures as InvalidDataException while preserving the original exception.
- Share UUIDv4 validation across vault metadata, the vault registry, and device identity storage.
- Reject schema version zero and require AES-256-KWP with a 40-byte wrapped vault key.
- Validate Argon2id salt length, iteration count, parallelism, and minimum memory.
- Test malformed CBOR, invalid Argon2id parameters, and reading public metadata from a file with a newer schema version.

## [ShellKrypt 0.0.15] - 22/11/2026

### Encode and decode V1 vault metadata with CBOR

- Serialize all ten public metadata fields in canonical CBOR order.
- Validate the expected field names, UUID byte length, and absence of trailing data when decoding.
- Simplify header creation to accept VaultPublicMetadata and encode it internally.
- Read public metadata directly from a .skvault file into a typed object.
- Add a metadata round-trip test and adapt the existing header tests to the typed API.

## [ShellKrypt 0.0.14] - 21/11/2026

### Add the V1 vault header format and update dependencies

- Read and write the 4096-byte SKVAULT1 header with big-endian length fields and zero padding.
- Validate the file signature, header size, and metadata length before extracting metadata from disk.
- Model public vault metadata, Argon2id parameters, and wrapped key information.
- Add System.Formats.Cbor 11.0.0 to the vault project.
- Test the V1 byte layout, invalid metadata lengths, file-based metadata reads, and replacement of existing registry contents.
- Update Avalonia to 12.1.6, Coverlet Collector to 10.1.1, Microsoft.NET.Test.Sdk to 18.12.0, and xUnit v3 to 4.0.3.
- Update third-party notices to reflect the dependency changes.

## [ShellKrypt 0.0.13] - 18/11/2026

### Add vault registry saving and first-run loading

- Return an empty vault list when vaults.json or its directory is missing.
- Use the same validation rules when loading and saving registry entries.
- Create the data directory as needed, write and flush the registry to a temporary file, then move it into place and clean up.
- Add tests for missing registry files, malformed JSON, invalid UUIDv4 identities, and reading back saved entries.

## [ShellKrypt 0.0.12] - 17/11/2026

### Add vault registry loading and validation

- Load vault registry entries from the vaults.json array.
- Reject null entries, invalid UUIDv4 identities, empty or relative paths, and duplicate vault identities.
- Add tests for reading single and multiple entries and rejecting duplicate identities without modifying the file.
- Rename DeviceIdentity to DeviceIdentityEntry and update application, storage, and test references.

## [ShellKrypt 0.0.11] - 16/11/2026

### Use temporary files for device identity creation and add vault registry entries

- Serialize, flush, and close a temporary file before moving it to device.json.
- Move the completed file with overwrite disabled and clean up temporary files in a finally block.
- Extend creation tests to verify temporary file cleanup after success and failure.
- Add VaultRegistryEntry with required vault_id and vault_path JSON properties.

## [ShellKrypt 0.0.10] - 14/11/2026

### Show startup errors when device identity initialization fails

- Add a dedicated startup error window with wrapped messages and a Close button supporting Enter.
- Catch expected JSON, identity validation, file access, and application data path errors during initialization.
- Display the failure reason instead of opening the main window when identity initialization fails.
- Keep main window construction outside the identity error handler.
- Add a parameterless window constructor for XAML runtime loading and chain message initialization through it.
- Reuse application-wide window and text styles without changing the normal startup interface.

## [ShellKrypt 0.0.9] - 14/11/2026

### Initialize persistent device identity during application startup

- Add LoadOrCreate to load existing identities and create a new identity only when device.json is missing.
- Ensure the application data directory exists before loading the identity.
- Initialize device identity before creating the main window and retain it in the App instance.
- Preserve malformed JSON and invalid identity files instead of replacing them.
- Add tests for first-run creation, identity reuse across store instances, and unchanged existing file contents.
- Verify malformed JSON and invalid identities propagate errors without generating replacement identities.

## [ShellKrypt 0.0.8] - 13/11/2026

### Add device identity creation and storage tests

- Generate UUIDv4 device identities and persist them as JSON.
- Create missing application data directories and flush identity data to disk.
- Use exclusive file creation to prevent overwriting existing identity files.
- Test loading valid identities and rejecting missing files, malformed JSON, missing fields, and invalid UUIDs.
- Verify rejected files remain unchanged and newly created identities can be loaded by another store instance.
- Test overwrite protection for empty, malformed, and valid existing files.
- Switch to xunit.v3.mtp-off 4.0.2 to resolve the .NET 10 test runner conflict while retaining VSTest and Coverlet support.
- Remove the ineffective TestingPlatformDotnetTestSupport setting and update the dependency notice.

## [ShellKrypt 0.0.7] - 13/11/2026

### Extend version vectors and add device identity loading

- Merge version vectors using per-device maximum counters without modifying either source.
- Load existing counters with positive-value validation and export independent dictionary snapshots.
- Simplify causal comparison while preserving equality, dominance, and concurrency detection.
- Add tests for merge isolation, conflict-resolution causality, counter import/export, and overflow protection.
- Resolve the application data directory using the platform-specific .NET API.
- Add the device identity JSON model and load existing device.json files with UUIDv4 validation.
- Upgrade Avalonia packages to 12.1.5, Microsoft.NET.Test.Sdk to 18.11.0, and xunit.runner.visualstudio to 4.0.1.
- Migrate tests to xUnit v3 package 4.0.2 while preserving VSTest execution and Coverlet compatibility.

## [ShellKrypt 0.0.6] - 04/10/2026

### Add UUID binary codec and validation tests

- Encode and decode UUIDs using RFC 9562 byte order.
- Reject UUID byte sequences that are not exactly 16 bytes long.
- Test byte ordering, round-trip conversion, and invalid input lengths.

## [ShellKrypt 0.0.5] - 30/08/2026

### feat(desktop): refine locked vault interactions

- add password visibility and Enter-key feedback
- standardize unlock button hover and pressed states
- prevent visible seams during locked-view transitions
- align locked-flow icon and text sizing

## [ShellKrypt 0.0.4] - 22/08/2026

### feat(desktop): complete the locked vault access flow

- add shared Material Symbols icon resources
- refine the welcome and vault list presentation
- build the vault details and unlock views
- add animated forward and back navigation

## [ShellKrypt 0.0.3] - 11/08/2026

### feat(desktop): build the locked vault selection screen

- Add the semantic light color palette and global text colors
- Refine the responsive welcome panel
- Add a scrollable placeholder vault list with custom item states
- Add the styled create-vault action
- Add icon resources and the Material Symbols license

## [ShellKrypt 0.0.2] - 09/08/2026

### feat(desktop): add the initial locked vault experience

- Add the locked view and its welcome, vault list, details, and unlock content
- Add animated transitions for vault selection
- Design the welcome panel and extract shared color resources
- Bundle Noto Sans and apply it globally
- Set the minimum application window size

## [ShellKrypt 0.0.1] - 09/08/2026

### feat(desktop): add initial application window

- Add the Avalonia application entry point
- Add a minimal Hello World window
- Organize window files under Views
- Add a project-specific .gitignore
