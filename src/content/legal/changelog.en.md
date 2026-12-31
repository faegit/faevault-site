---
title: "Changelog"
description: "FAEVault Android changelog"
locale: en
translationKey: changelog
order: 0
---

# FAEVault Android Changelog

This changelog records features and fixes for the FAEVault Android client only. Desktop changes are maintained in their own repository.

---

## 5.1.1 - 2026-12-31

- Tap the search icon to search. The last 12 queries persist across launches. Tap a chip to repeat a search, remove individual queries or clear the history.
- Refined lock, unlock and card expansion animations and improved blur during page transitions.
- Improved linked autofill details and compatibility with entries from the desktop app.
- Updated cloud drive and WebDAV sync checks, cloud vault information retrieval and backup handling.

---

## 5.1.0 - 2026-12-27

- Show a single progress bar for cloud drive and WebDAV sync. Progress no longer moves backward when switching stages or retrying a transfer.
- Fix the transfer page so it immediately reflects changes when you link or unlink a cloud vault, without having to reopen the page.
- When background privacy is enabled, cover the app with solid white in light mode or solid black in dark mode as it moves to the background.
- Improve batch tag selection, match tag colors across entry lists and details, and wrap tags onto additional lines when needed.
- Refine linked app, website, and autofill suggestion cards in entry details. Simplify category labels and remove repeated text from one-time password subtitles.
- Improve the dot pattern on the home header, soften the background behind the home “+” menu, and make frosted glass consistent across popups. Refresh the scanner layout and module icons.

## 5.0.4 - 2026-12-24

- Add patterned passwords and random passphrases with customizable group formats, separators, and word lists. Highlight digits in the theme primary color and special characters in green.
- Improve module reordering, date/time and website editing, and tighten module header action spacing.
- Move Markdown import to the header. Enlarge the editor and let it grow with content up to a maximum height, then scroll within the field.
- Keep the unlock waiting animation at a constant speed and enter the main screen directly on success. Fix the position of entry long-press menus.
- Refine password display, dialog button layouts, navigation, and scrolling, and correct the authorized-device count.

## 5.0.3 - 2026-12-16

- Expand the authorized devices window and improve device management and scanning.
- Refine unlock, navigation, and card animations for smoother interaction.
- Improve passkey, autofill, and synchronization compatibility and reliability.

## 5.0.2 - 2026-12-08

- Add device codes and pre-authorization: show this device's code (QR or text) under Authorized devices; another device can scan or paste it, match the short fingerprint, and receive read-write authorization without both devices being online at the same time.
- Add an add-device screen showing the other device's name, platform, and monospaced fingerprint; adding requires ticking "I have matched the fingerprint". If the device ID already exists with a different public key, a second confirmation is required before replacing it.
- Pre-authorized devices appear as "Pre-authorized · not connected yet" with their fingerprint and can be removed at any time.
- LAN sync and file-transfer QR codes now include the host name, platform, and public-key short fingerprint (`dn`/`dp`/`dfp`, display only); after scanning or pasting an address, a "Connecting to X (fingerprint Y)" confirmation appears first. Older QR codes keep the previous direct-connect behaviour.
- LAN import also shows the host identity confirmation before connecting.
- Fix re-authorization not refreshing the in-memory session, which could make the next save hit a stale sequence.
- Fix the card "scan" action bypassing the two-photo limit: the button is now disabled at the limit, and the camera path shares the same limit as the gallery picker.

## 5.0.1 - 2026-12-07

- Manage the app and multiple websites together under External associations, with individual copy actions in login details.
- Improve passkey request compatibility and error handling, including a clear message when a passkey already exists.

## 5.0.0 - 2026-12-03

### Added
- Split cloud publishing: the authenticated head and immutable encrypted data objects are uploaded separately, with data addressed by content digest, so appends no longer re-upload the whole vault. Single-file and split vaults share one logical PMV read model.
- Atomic publishing to cloud drives (SAF): the full payload is written to a digest-named staging object and verified byte-for-byte, the previous revision is renamed to a history generation, and the staging object is renamed into place. Rename failures roll back, and unsupported folder capabilities fail closed instead of streaming over the live file.
- Import from cloud: choose a cloud folder, enter the password and an optional certificate fingerprint, then download and import. Changed heads, missing vaults and upgraded vaults produce explicit prompts.
- Cloud transfer stages retry automatically (0/150/400 ms) without reusing unverified downloads, re-selecting the remote when needed.
- LAN device discovery: online announcements are signed with Ed25519 and encrypted with AES-GCM, letting authorized devices discover and auto-sync on the local network.
- Each cloud target (Drive/WebDAV) keeps its own state while the local PMV still has a single operation owner; settings now show LAN auto-sync and the number of online authorized devices.

### Fixed
- Device sync authorization copy now says the authorization lasts until revoked in device management instead of claiming it is valid for one sync; transfer-station copy now refers to QR-code connection.
- Unified entry and module icons, font sizes and weights, theme animations and frosted-glass styling; added unit tests for category header colors, input restrictions and drag hit testing.
- Updated the hardcoded-Chinese baseline, UiText copy and English translations.
- Fixed WebDAV atomic-replace and split-read edge cases, and added cloudSplitHeaderSha256 verification to the cross-platform store_interop vectors.

---

## 4.6.15 - 2026-11-28

- Password masks now have a 16dp minimum font size while still honoring system font scaling and the platform password transformation's selection, accessibility, and copy protections. Applies to unlock, restore, editor, WebDAV, password change, and backup import/export fields.
- System font size and bold-text preferences now also affect explicit heading weights, monospace content, and the alphabet sidebar; settings titles use SemiBold.
- The unlock wait animation pulses three vertices of an inverted triangle and connects them counterclockwise in place on success, inside a fixed 44dp rounded square. Add unit tests for equilateral geometry and pulse bounds.
- Entry lists, details, editor, and trash now share monochrome outline category icons without circular backgrounds. Add nine outline icon resources and instrumentation tests for password mask sizing and system typography.
- Select single-, two-, or three-column home layouts from one shared dropdown.
- Fix the initial drag jump after long-pressing home cards in two- and three-column layouts. Replace account action icons with Rename and Soft delete text buttons, with localized labels.
- Use colored outline category icons on neutral gray backgrounds and remove page-header icon backgrounds. Restore the home header gap and use opaque theme blue for the add button.
- Choose two or three home columns from the shared dropdown. Align category names and counts, with drag sorting available in three-column mode.
- Move Check now below the security summary, disable it while scanning or when data is unavailable, and remove numeric progress text while retaining the ring and progress bar.
- Restore saturated, single-color category icon backgrounds with corner dots; tighten the home add-menu shadow, use theme blue for selected navigation icons, and reduce spacing between home and secondary list entries.
- Restore the frosted capsule home actions, wait for the appearance menu to close before switching themes, strengthen menu shadows, and soften category icon backgrounds.
- Theme switching now expands from a feathered circle at the top center when entering dark mode and recedes when returning to light mode. System-follow mode detects the active system theme correctly.
- Menus, the search field, and dragged home cards share a frosted surface with softer shadows. The light-theme background and disabled text-button colors are adjusted to match.
- Long-pressing a home category without moving keeps the card in place and restores the normal press state. Shadows and opacity transition more naturally on drop, and the bottom navigation no longer shows an extra ripple on the selected tab.
- Add shared page icons and instrumentation tests for glass shadow layers and the unlock text button.

---

## 4.6.14 - 2026-11-22

- Press and hold to play GIFs, animated WebP images, and Motion Photos with embedded MP4 video. Release to return to the still image. Playable photos show a LIVE badge, and backups retain the original attachments.
- The main pages use floating capsule bars. Content scrolls behind them and fades near the edges of the screen. Subpage scroll areas extend to the bottom of the screen.
- LAN sync, full-vault import, and file transfer use separate authorization flows. Sync verifies vault identity, and file transfers require the host to approve the connection.
- Remove line breaks typed or pasted into username and password fields when editing entries.

---


## 4.6.13 - 2026-11-18

- Fix the blank Mermaid download menu in the detail view and editor preview. The menu shares the entry context menu’s translucent background, shadow, and rounded ripple, and shows both SVG and high-resolution PNG options.
- Download Mermaid diagrams as scalable SVGs or high-resolution PNGs. PNG export uses a higher resolution and caps the pixel count for large diagrams.
- Connect to an existing vault file directly. Cancelling a reconnection or encountering an error keeps the previous connection, and shared folder access stays available to other vaults and local backups.
- Manage tags by category. Renaming, batch edits, and sorting apply to the current category.
- Check now starts the password scan after the detection settings card finishes collapsing.
- Cloud sync, transfers, and imports and exports start a foreground service when the task begins. The same progress notification stays visible in the background. Tasks that require an unlocked vault stop when it locks.

---

## 4.6.12 - 2026-11-11

- Import `.md` files in the Markdown editor, download `.md` files from the detail view, and save individual Mermaid diagrams as PNGs. The editor scrolls independently, and task lists retain square checkboxes.
- Share images through Android's share sheet. Compress saved images in the editor, and hide the compression option once compression succeeds.
- Read images and attachments one at a time during batch import, pause saving while imports finish, and fix a duplicate-attachment bug that could remove an existing file.
- Align full-screen card headers, respect bottom safe areas, improve search keyboard and sheet transitions, and raise the trash action bar. In-app notices stay in place above dialogs.
- Return to the originating page after opening a search result. Manage hidden categories in one confirmation dialog and use long-press on the home screen to reorder categories.
- Hide sensitive one-time codes by default, simplify their details, and refine English category names.

---

## 4.6.11 - 2026-11-11

### Features and fixes
- Add global entry search on the home screen and focus its input when search opens.
- Allow home categories to be archived while arranging them and restored from the hidden categories view.
- Improve browser autofill suggestions during keyboard transitions.
- Use circular selection controls throughout, including touch feedback and hidden category selection.
- Refine card expansion, dialogs, and scrolling to reduce jumps and extra bounce.

---

## 4.6.10 - 2026-10-23

### Improved and fixed
- Move the screen-capture session note into the Allow screenshots help tooltip and remove the inline note below the switch to reduce settings-page visual noise.
- Unify search fields across settings, security lists and pickers, lock the bottom navigation order, reuse the maintenance/security header icons, and keep bottom sheets anchored while expanding to the status bar when the keyboard opens.
- The update dialog can now be closed while downloading, verifying or preparing the install. The task continues in the background, the foreground-service notification stays visible with progress, and reopening About shows the dialog again.
- Fix upward drag-to-reorder on the home category grid repeatedly jumping: auto-scroll no longer attaches and detaches the placement animation every frame, and the other cards use a shorter transition into their new positions.
- Start the popup shadow about 40 ms after the card and reach full strength when the card settles, keeping a subtle sense of depth without a noticeable lag.
- Change the Background lock presets to immediately, 5 seconds, 15 seconds, 30 seconds and 1 minute; a legacy 2-minute value migrates to the nearest 1-minute preset.

## 4.6.9 - 2026-10-20

### Security hardening
- Screen capture consent lasts for the unlocked session and is revoked on lock, vault switch or restart; protect paused UI and Android 13+ recent-task previews.
- Route pairing URLs through sensitive clipboard cleanup and explain system/keyboard history limits.
- Isolate autofill fields by origin and require confirmation for multi-origin forms.
- Constrain remote browser trust to signing identities bundled in the app.
- Require an authenticated Keystore CryptoObject for explicit Passkey verification; explain permanently invalidated device keys and handle cancellation quietly.
- Authenticate and encrypt WebDAV routing and credentials together, migrate legacy settings, and validate download and redirect targets.
- Bound update and breach-check responses and redact entry logging.

### Media and attachments
- Write selected images and attachments straight into the encrypted vault instead of copying them into cache and migrating on save; media added while editing is tracked in a pending list, released after the entry is saved, cleared immediately when editing is cancelled, and stale sessions older than 7 days are pruned on the next import.
- Stream content of unknown length directly into the vault, so large files need no up-front size check or extra disk space.
- Show a blocking import dialog with byte progress: keep the app in the foreground, do not close it, and do not delete or move the source files; large files also warn about the wait. The dialog keeps the screen on and blocks the back gesture.
- Preserve both local and remote pending media lists when merging diverged vaults so attachments being edited are not reclaimed by sync.

### Improved and fixed
- Add a Background lock setting: lock immediately (default), or after 15 seconds, 30 seconds, 1 minute or 2 minutes. The UI stays hidden during the grace period, the deadline is re-checked on return using the monotonic clock, and a reclaimed process locks immediately because the key disappears with memory.
- Narrow the popup entry rise from 48dp to 16dp and fade the elevation shadow in only after the card lands, fixing the right-angled shadow rectangle produced by the dialog window clipping and by shadow rendering from a translucent layer's bounds.

---

## 4.6.8 - 2026-10-09

### Improved and fixed
- Move encrypted preference work off the main thread for cloud-card expansion, switches and provider changes; inspect only the visible sync provider.
- Keep ordinary settings immediately effective while saving in order in the background; re-entering a page sees pending values.
- Reduce per-frame recomposition and gesture restarts in switches, segmented controls, buttons, QR/image scaling and security overview animations.
- Reuse existing tag suggestions while editing instead of scanning and sorting vault entries after each keystroke.
- Fix WebDAV association loading and stale results during rapid toggles, locking, vault switching and sync acknowledgement.

---

## 4.6.7 - 2026-10-07

### Added and improved
- Fix update version checks on Android 8 and use the system user-interaction callback to reset idle timing for keyboard input.
- Add confirmed device removal with signed app-sync authorization revocation and persistent record deletion; the current device and peer vault files are retained.
- Remove deletion-record cleanup; retain permanent deletion markers and reclaim obsolete append blocks through existing compaction.
- Preserve custom tag text without translating user data.
- Clear cached OTP display values on lock and disallow cached code reads while locked.
- Use a balanced5dp checkmark stroke, and reserve a stable device-record viewport so asynchronous loading does not disturb popup motion.
- Enlarged login dots and success checkmark, matched the Organize icon size to other navigation icons, and disabled phase size animation to prevent diagonal movement on lock.
- Device records show only verified, currently authorized devices; missing, revoked, expired and invalid authorizations are hidden.
- Fixed dialog scrolling not refreshing user activity and triggering idle lock; genuine inactivity and background locking remain intact.
- Login and password verification show three dots pulsing left to right, with a checkmark only on login success; reserved bounds prevent clipping.
- Card dialogs rise from below, including trash, exclusions and password generation; login pages fade and use a compact waiting container.
- Unified autofill candidate ranking across website origins, linked applications, titles and keywords, with case-insensitive, full-width and related-name matching. Similar candidates do not bypass origin authorization.
- Added custom-field matching, manual field-role selection and encrypted remembered autofill associations. Exclusions and associations travel with vault synchronization.
- Added opt-in remote-update reminders per cloud target, with a silent initial baseline, duplicate suppression and a later option. Checks do not download or overwrite the vault. Android checks while foregrounded and unlocked; PC checks while running and unlocked.
- Updated the Organize icon and corrected backup-device/cloud-status translations and column-selector layouts.
- Moved device records into security settings and removed separate sync/maintenance entries.
- Device names follow the operating system. Android falls back to the model when the system name is unavailable; PC uses the computer name. Views refresh on opening and foreground activation; normal saves and synchronization update remote records.
- Simplified the device page to names, activity and authenticated authorization records, without an application nickname editor.
- Made the Organize icon smaller with a lighter partially filled folder.
- Merged the camera zoom control into a single pill: it used to show 0.5x/1x/2x side by side, but most devices report a minimum ratio of 1.0, so 0.5x was filtered out and only two buttons actually remained. It now shows the **live** ratio, switches between the two stops when tapped, and follows pinch gestures. The control is hidden entirely when the device cannot zoom to 2x, and falls back to the device minimum when 1x is unreachable. The scan and capture screens share this control.

### Fixed
- Fixed the in-app updater being triggerable more than once: the guard read a snapshot computed during composition, so a tap still saw the previous frame's value, and double-tapping "Enable" launched two system settings activities and delivered two callbacks. The guard now evaluates the state object itself and is set synchronously outside the coroutine; "Enable" gained its own latch and is disabled while in flight.
- Fixed concurrent downloads trampling each other: both used the same `.part` file, interleaving their writes, and one side's `finally` deleted the file the other was still writing to, so the SHA-256 could never match. The latch moved down into `AppUpdater`, which owns the shared resource, and the temporary file name is now unique per download.
- Fixed update downloads being cancelled when leaving the page: they ran in the coroutine scope of the "About" section, which is destroyed by four separate paths (collapsing the accordion, scrolling out of the LazyColumn viewport, switching bottom-nav pages, and rotation), so downloads died halfway and a discovered update vanished silently. State and jobs now live in a process-level coordinator, so downloading continues while backgrounded and across page recreation; returning to settings re-reads the state and picks the progress back up. Background execution is still backed by the existing foreground notification.
- Fixed a bogus "Update check failed" message when leaving the page: `runCatching` swallows `CancellationException`, so disposal-driven cancellation was reported as a failure.
- The downloaded package is now checked against the expected package name. Signature comparison uses intersection semantics, so any other package signed with the same release key previously passed `verify()`; version comparison now uses `longVersionCode`.
- Fixed Chinese leaking into the English UI when history restore failed ("Unlock the vault first", "The vault session changed").

---

## 4.6.6 - 2026-10-02

### Added
- Autofill exclusions: register "do not fill here" per application, website or process, and manage them from settings. Exclusions are written into the encrypted payload and into PMVE metadata as an `autofill_exclusions` object, so they travel with backup export, import, LAN synchronization and cross-vault merges, and the desktop client reads the same rules.
- Exclusions are recorded as `states` rather than bare lists: each member carries `updated_at` and `deleted`, and merging picks the greater timestamp per key with deletion winning ties. Deletion therefore propagates instead of being local-only, and a later explicit addition restores a removed member. Timestamps increase monotonically, so moving the system clock backwards cannot write an old value back.
- Local preferences are demoted to a cache: locked and background autofill only read the cache, while edits commit immediately to the authenticated vault and publish exactly what was saved. The cache is refreshed from the vault after unlock, import and synchronization. The first upgrade migrates existing local exclusions instead of overwriting them with empty metadata.
- The merge contract is shared by both clients: `spec/autofill_exclusions_v1_fixtures.json` is the single source of truth, and Android and desktop must both pass its list-result and commutativity cases.

### Fixed
- Fixed post-unlock maintenance potentially writing back an older version: the maintenance task saved using the snapshot taken at unlock time, and another process may have committed content during the unlock animation, so the save overwrote it. Maintenance is now rebased onto the latest authenticated commit before saving.
- Fixed the local device still reporting "transferring" after the peer ended the transfer: shutdown forgot to reset `lanTransferActive`.

---

## 4.6.5 - 2026-10-02

### Fixed
- Fixed passkey entries being unable to use tags. Tags are pure metadata, yet they were excluded in four places: cleared on load, dropped on import, missing from the tag index, and without a bulk entry point in the list. The entries themselves remain uneditable (key material is written only by Credential Manager), but in mixed categories they can now be filtered and reorganized.
- Fixed the local device still showing "Disconnected" after the peer disconnected: `/api/transfer/end` mistakenly set `transferActive.set(true)`, contradicting the shutdown that followed, so the status flag stayed at "transferring" and `updateStatus()` republished it; the user had to tap once to settle. Shutdown now resets paired, `transferActive` and `latestOp` together.
- Fixed "Close page" asking for confirmation even after disconnecting: it now only confirms while a session is still live, and returns directly once already disconnected. Both the sync page and the transfer page follow this rule.

### Changed
- The cooldown is now a persistent countdown notification. The reason for locking was previously emitted once and disappeared, but "how much longer" has to refresh every second. The remaining seconds became independent state rendered by the notification, and other events no longer overwrite it during the cooldown. Errors are now red: `UiEvent.Error` and `Info` have identical fields, so only a state bit can distinguish them, not wording.
- The cooldown points out that the fingerprint still works: the unlock screen pops up `BiometricPrompt` automatically, so users with a fingerprint enrolled need not simply wait.

### Security
- Repeated failures during sensitive-action verification now lock the vault. The vault was already unlocked yet the master password was guessed wrong five times in a row, which means whoever is holding the device is probably not the user. That failure demotes the session to locked and clears the decrypted in-memory state (derived keys, plaintext entry cache, media keys). Only that path locks the vault when it fills the counter itself, so a wrong password typed into the autofill or passkey system dialog cannot lock the main session the user is working in.
- Cooldown state now records the failure source. The unlock page, sensitive-action verification and the autofill/passkey dialogs all share one counter; recording which entry produced each failure lets the lock screen say that a sensitive action was refused rather than implying a mistyped unlock password.
- A successful fingerprint unlock ends the cooldown immediately. A fingerprint is a live hardware check, not a password guess, so a user who mistyped their password is not left behind their own fingerprint prompt for 30 seconds.

---

## 4.6.4 - 2026-09-30

### Fixed
- Fixed the file transfer page refusing to stay closed: pressing "Close page" made it come straight back. Closing only cleared the open flag, while the effect that starts the view set it open again as long as the session flag was still true — and that effect re-ran whenever the pairing sequence changed, so a freshly closed page revived immediately. The closed state is now tied to the pairing sequence: within one pairing, closing is terminal, and a new view only opens when the other device pairs again.
- Fixed the role being recorded wrongly on disconnect. The disconnect callback also "started a session", and the host-side flag it read had not been refreshed yet, so a stale role got frozen as this device's identity and the view ended up crossed after disconnecting.
- Fixed only one side showing the full sync information after a LAN sync finished on both devices while the other merely said "closed". The host side had no result source at all; it now decodes the complete merge statistics from the response (including passkey conflicts and lineage). The UI decision was extracted into a mutually exclusive "result / disconnected / live" decision that looks only at the result itself — the result card was additionally gated on "no other channel is busy", and there is a recomposition window between the sync-finished flag clearing and the result being written where neither condition holds.
- Fixed "Disconnected" filling the sync page the moment a scanned sync started. A live session used to fall into the "disconnected" branch; it is now its own case, with the session panel conveying state and progress.
- Fixed leftover Chinese in the English UI: the cloud drive and backup device names are bare Chinese interpolated into a template, so the outer translation wrapper received the already-interpolated whole string, found no table entry, and printed it verbatim. The backup volume's parentheses now follow the language (full-width in Chinese, half-width in English).
- Fixed three hardcoded Chinese strings in the sync result. They used to be whole-string templates, and the guard, which reasons line by line, could not see the wrapping context and treated them as newly untranslated copy.

### Changed
- Disconnecting during a sync now asks for confirmation first: interrupting abandons the in-flight merge and upload and can leave a half-merged state, which costs more than interrupting a transfer. The transfer page already confirmed; the sync page did not.
- The exit after a session ends is uniformly called "Close page". After a disconnect there is nothing left to disconnect, so the button that remains really means "close this page".

---

## 4.6.3 - 2026-09-29

### Fixed
- Fixed "device authorization records cannot be read" breaking key authentication for every device on a shared vault. Older codecs accepted a 4-bit permission mask (bit3 has no defined meaning) and signed such records into the vault metadata; the strict 3-bit check raised during decoding, and because the authorization list is parsed all-or-nothing, a single historical record made the whole list unreadable and left every device unable to authenticate. The permission record now keeps the exact value found on the wire (so re-encoding reproduces the original bytes and signatures keep verifying) and undefined bits are projected away at decision time, so they can never grant an operation. Existing vaults need no migration or re-entry — they open and work as-is.
- Fixed transient export/transfer grants permanently blocking later persistent grants for the same device. Transient grants minted their epoch from the current millisecond clock (~10^12) while persistent grants use an incrementing counter; sharing one epoch sequence let a transient grant outrank every later persistent grant for that device. The two now use separate epoch namespaces that do not participate in each other's ordering, while each record is still verified against the vault key on its own and a device passes under either namespace — so this cannot grant more than the vault itself signed.
- Added a cross-end vector for a record carrying undefined permission bits (`permissions=15`), covering decode, signature verification, byte-exact re-encode, and the fact that bit3 grants nothing. Both test runners now iterate every case so further boundary vectors can be added without code changes.

---

## 4.6.2 - 2026-09-26

### Security
- Changing or resetting the master password rotates the vault root key and signing identity and re-encrypts entries, trash, and attachments. An old password combined with an old header can no longer read the updated vault. Historical backups retain their original credentials; save the new recovery key and reconnect other devices after rotation.
- Strengthened session checks for sensitive exports, master-password verification, and asynchronous operations so stale actions cannot continue after locking or switching accounts.
- Strengthened LAN pairing rate limits, pairing credential rotation, and session authorization. File transfers now require device proof and confirmation for the current connection.
- Hardened legacy autofill binding confirmation, Passkey operation-token storage, and interrupted backup handling.
- In-app updates now verify server-provided SHA-256 digests, restrict HTTPS redirects, check download integrity, and remove incomplete files on failure.

### Improved
- Bottom floating buttons and action bars share persistent blur sources, including empty lists, loading states, and searches with no results.
- Bottom action controls now use half the window width as a minimum and grow to fit their content within safe side margins, preventing delete labels from wrapping vertically after selecting all items.
- Restored transparent backgrounds for the login page's add-account and username controls. Reduced the upward movement when the keyboard opens while preserving input visibility and scrolling.
- Changelog and privacy-policy links now open the corresponding official website pages.

### Fixed
- Fixed stale search updates moving the caret or restoring deleted text during long-query editing; added a trailing clear button.
- Restored immediate press feedback on home category cards. Corrected leading-padding coordinates when entering drag mode and settling after release, removing the small upward jump while retaining shadows and reordering.

---

## 4.6.1 - 2026-09-23

### Added
- Offline scanning: document edge detection and perspective correction now use OpenCV, and QR capture uses CameraX + ZXing — the **Google document-scanner and Code Scanner dependencies were removed** (no GMS device required; scanning stays entirely on-device).
- Image blur: new "Images" setting; entry thumbnails and image previews are blurred by default and the original is shown only after the required verification.
- Tags: batch add now supports multiple tags (parsing Chinese/English commas, spaces and newlines).
- Card dates: normalised input and display (`YYYY-MM-DD` / `MM/YY`) plus a stored "long-term" sentinel.
- Password health: weak passwords are now judged by zxcvbn scoring.
- Scrolling: a visual edge bounce replaces the platform stretch effect.

### Improved
- Capture quality: switched to `CAPTURE_MODE_MAXIMIZE_QUALITY` (the previous mode skipped 3A convergence and often captured unfocused frames); 4:3 is pinned with a higher-resolution preference; the crop source cap went 1800 → 3000; the review-screen output is no longer re-compressed.
- Camera zoom buttons are anchored to the bottom edge of the preview image, inside the frame instead of on the black bar.
- Secondary-page titles are now centred; the security list's count moved to its own line in the same colour as the title; the help icon gained its trailing margin and a larger touch target.
- Background-task notifications stay visible at all times instead of being withdrawn when the app enters the foreground; terminal notifications also appear in the foreground.
- Clipboard: overdue sensitive content is swept when the app returns after process death; the clear delay is configurable (0–600 s, `0` = never).
- Bottom navigation label 「库维护」 renamed to 「整理」.

### Fixed
- Bottom sheets (app picker / fill picker / module picker) were painted at the top of the screen instead of as bottom cards.
- Storage: merge write-back now streams and reuses the source container instead of rewriting it wholesale; a read-only object manifest descriptor was added.
- Security (current per-item status in `security_audit/SECURITY_AUDIT.md`): the external-action flag could bypass auto-lock permanently; cross-account pending import was not bound to a target vault; CSV formula injection; WebDAV credentials entered saved state; the WebDAV client cache key held a plaintext private key; dependency-repository boundary.
- Build: `gradle/verification-metadata.xml` was missing two checksums, which made online builds fail unconditionally; `org.gradle.jvmargs` raised from 2g to 4g (release packaging OOMs when run in the same invocation as tests).

### Removed
- Deleted the `docs/` directory (43 plans and design notes) and stray repository logs; removed the outdated cross-platform icon spec and OTP spec (`spec/icons/`, `spec/OTP_SPEC.md`).

---

## 4.5.0 - 2026-09-14

### Added
- Autofill exclusion entries are written into the PMV vault, so they travel with the vault on export, sync, and migration, and are restored after import.

### Improved
- Normal dialogs regain the full-window background blur and dimming shared with the recycle bin, covering the bottom navigation area and the layout after the keyboard collapses; autofill dialogs stay unchanged.
- Home add buttons and pickers align to the right edge with 8dp spacing; the picker's vertical scroll hint keeps a fixed spacer.
- The target horizontal coordinate of home category reorder animations is clamped within the left/right safe-area margins, avoiding the card sticking to the left edge when released.
- The update card swaps content between version notes, download, verification, install permission, and error states and re-lays out, preventing overlapping text and progress bars.
- PMV imports now check readability, size, format, and redundant file headers before account naming; invalid or duplicate names keep the naming dialog open and show an error.
- Username menus size to their content; the switch-user menu is at least as wide as its button; shared dropdown menus cap at 360dp and the switch-user menu at 320dp.
- Unified popup card templates, background blur, close buttons, and scroll-hint effects.
- Improved home category card ordering, single-column floating margins, and right-aligned add FAB / dropdown picker.
- Unified heights for secondary-page add buttons and bulk-action bars; the tag action menu sizes to its text.
- Database temp-file cleanup and PMVE compression are now maintained automatically in the background; the manual cleanup entry was removed.
- Cancelling cloud auto-sync now correctly finishes the pending callback; foreground sync keeps the silent status notification, preventing a hung upload/readback flow or a vanished status.
- Polished the image viewer entrance animation, unchanged-since copy, and more-actions wording.

---

## 4.1.0 - 2026-08-29

### Added
- In-app updates: "Download update" on the About page downloads the APK inside the app, verifies the signature and version, then upgrades through the system installer instead of opening a browser; the first use requires allowing "Install unknown apps" in system settings.
- Markdown rendering upgraded to a full-document WebView: offline rendering supports Mermaid flowcharts/sequence diagrams and other diagrams; the renderer sanitizes HTML and restricts script origins and remote requests to prevent injection and external calls.
- Markdown viewer refactored: styles and interactions extracted into standalone assets (markdown.css / viewer.js) loaded via WebViewAssetLoader on an https same-origin basis; Mermaid diagrams get per-diagram containers (mermaid-card) with toolbars (fit / reset / fullscreen); scrolling-first gestures on body text (single-finger scroll when not zoomed, two-finger pinch, double-tap zoom; single-finger pan after zoom); diagrams can enter native fullscreen; code blocks get one-tap copy (honoring the clipboard TTL auto-clear); wide tables scroll horizontally.
- Markdown viewer scope simplified: only headings / text formatting / lists / task lists / tables / quotes / code blocks / images / Mermaid and internal navigation (auto TOC + #anchor in-page jumps) are supported; external URLs, mail, phone, file paths, cross-document links, and custom schemes are ignored without navigating (vault content never leaves the device).
- Fixed Mermaid diagrams not rendering: the code-block copy button injection polluted the diagram source and broke parsing; Mermaid blocks are now skipped.

### Improved
- One-time codes (OTP) cache derived results per time window, avoiding per-second decryption and HMAC work that stalled the UI.
- The autofill source list is memoized against vault content references, so input and sync heartbeats no longer trigger full-vault decryption.
- Breach-check full-vault decryption moved off the main thread to an IO thread; unlock and manual checks no longer freeze the UI.

## 4.0.0 - 2026-08-14

### Added
- New-generation PMVE encryption container: incremental commits, block-level encryption, object indexing, object-based media and attachment storage, automatic compression, large data and huge file support, with integrity checks.
- LAN communication upgrade: Spake2 mutual authentication, QR / PIN / certificate-fingerprint verification, transfer station auto-detects connection type (import confirmation / sync / file transfer).
- Cloud sync with two independent targets: cloud drive and WebDAV link independently, each with its own auto-sync interval and failure counters.
- Local backups: choose a local directory or external USB drive / hard disk, with scheduled overwrite (from real-time to monthly); target drives are identified by unique device identity to prevent accidental overwrites after drive-letter changes.
- Recovery key and password-reset flow reworked: recovery keys can be re-issued and saved; after verification the app unlocks immediately and enters the change-password flow; the old key stays valid until the new key is confirmed.
- Full English and Chinese UI coverage: hardcoded strings migrated to standard Android resources, taking effect immediately on language switch.

### Improved
- Autofill: indexed matching, app-name fallback display, password generation and fill when no match exists, Inline Autofill compatibility fallback.
- Markdown module: multiline text upgraded to Markdown with full-format rendering, edit/view toggle, formatted view on the detail page, and one-tap copy.
- High-resolution image viewing: screen preview + visible-region decoding, double-tap two-level zoom, multi-image swipe, memory-controlled for very large images.
- Security settings: screenshot protection and background UI hiding split into separate switches; sensitive-operation windows always keep FLAG_SECURE.

### Fixed
- Cloud auto-sync switch being overwritten by another target's polling / shared configuration.
- Copy-sensitive-content prompts not switching with the language.
- ID-type dropdown still showing Chinese after language switch.
- Unlock success animation replaying the ring fill.
- Losing detail-page images after importing many images / attachments, and misaligned placeholder text.
- LAN import / sync / file-transfer connection validation, timeouts, and result dialogs.

## 3.7.0 - 2026-08-02

### Added
- Autofill save requests survive the target app being reclaimed by the process during submission and continue after restoration.
- LAN file transfer can receive files, images, and other attachments and persists them.
- Transferred text is named by send time, format `message_YYYYMMDD_HHMMSS.txt`, for easy time-based lookup and grouping.

### Improved
- LAN transfer receive directory renamed from `FAEVaultshare` to `Vaultshare` for a cleaner path.
- Removed the "End transfer" button in the LAN transfer dialog; the dialog title bar's close button now ends the transfer.

## 3.6.5 - 2026-07-26

### Added
- Completed English UI coverage, including sync, security, maintenance, bank-card editing, biometrics, and recovery-key flows.
- App language selection in Appearance settings on Android 13 and later: follow system, Simplified Chinese, or English.

### Improved
- English app name unified to FAEVault; the Chinese name stays "保险库".
- Shortened the English maintenance navigation name to "Tools" and completed English time units for all interval sliders.
- Login entry tags no longer show an extra `#` prefix.
- Removed the first-launch batched permission requests for camera, gallery, location, and nearby devices; related permissions are now requested per feature when used.

### Fixed
- English security overview still showing the Chinese word "安全" for health status.
- Same-service handling potentially including Passkey or non-login entries; the feature now applies only to login entries.
- Bank-card editing page, auto-sync status, and next-run time retaining Chinese after language switch.

## 3.6.4 - 2026-07-24

### Added
- WebDAV create-directory switch now off by default, avoiding extra directory levels.
- Auto-sync supports independent drive + WebDAV dual targets with separate configs, schedules, and failure counters.
- Cloud sync page (drive / WebDAV) "upload overwrite / download overwrite / relink / unlink" buttons folded into a collapsible "more actions" area to reduce default visual clutter.

### Improved
- WebDAV upload-overwrite uses a temp-file + atomic-move strategy, falling back to direct write and temp cleanup on move conflicts.
- WebDAV conflict detection adds a byte-level SHA-256 fallback (comparing actual content when ETag is unchanged) to avoid false positives.
- Auto-sync scheduler refactored to iterate both targets in a loop; the "skip when cloud sync is running" check moves inside each loop.
- Switching auto-sync targets in settings restores that target's saved interval and switch state.
- Adjusted cloud section spacing in settings with separators between blocks.
- `saveAutoSyncPrefs()` split out of `saveAutoSyncSettings()` to allow persistence without a VM callback.

### Fixed
- Auto-sync pausing the whole feature instead of the failing target after three failures.
- Auto-sync `load()` falling back to old keys when the new per-target keys are missing, so 3.6.3 → 3.6.4 upgrades keep configuration.
- `put()` If-Match header handling of non-HTTP-standard ETags (such as `*`).
- `CloudCredentialStore.createDirectories` default `true` → `false` matching the UI switch.
- Auto-sync `runAutoCloudSyncIfDue` could miss a check because the `cloudSyncRunning` check moved too early.

## 3.6.3 - 2026-07-23

### Added
- Android 14+ Credential Manager Passkey Provider completes create and assertion, with system embedded verification and strong-biometric fallback verification.
- Passkeys saved, counted, and synced as a standalone cross-device entry type instead of borrowing the login credential type.

### Improved
- Existing entries with a "login + Passkey module" auto-migrate to a read-only Passkey type; they remain viewable, deletable, and syncable.
- Passkey requests bind the caller, relying party, credentials, and a one-time verification ticket; a successful biometric vault unlock can safely reuse this one strong verification.
- Bank-card and ID expiry status is kept in the sanitized list snapshot, so the list can show "expired / expiring soon" directly.

### Fixed
- Passkey counts still showing 0 on the home screen after creation, and entries being edited as login credentials.
- Duplicate-entry scanning possibly merging same-name same-account login credentials and Passkeys into one group.
- Some app Passkey requests failing due to Base64URL padding, native caller origins, or incompatible provider capability declarations.

## 3.6.2 - 2026-07-22

### Added
- Online update check on the About page, preferring the ABI-matching APK and falling back to the universal build.
- Entry detail page shows attachment name, type, size, and integrity info, with a safe export action using a custom download icon.
- Attachment display covers secure notes and all entry types with custom modules, no longer dependent on fixed category fields.

### Improved
- OTP list cards read OTP configuration directly from modular fields, preventing list rebuilds or memory reclamation from leaving only titles.
- Chinese/English UI resources re-converged to in-app switching; notification, recovery key, settings, and detail-page strings stay consistent.
- The Chinese "保险库紧急恢复密钥" naming unified; English uses the FAEVault brand.

### Fixed
- Secure-note edit page having attachments but nothing shown or acted on in the detail page.
- Passkey conflict records still entering credential candidates, reusable request tickets, and conflict details lacking warnings.
- Some background notifications not following the current app language.

## 3.6.1 - 2026-07-18

### Improved
- Bottom navigation Security Center icon uses the Material built-in Security icon instead of a custom PNG, staying visible in dark mode.
- Bottom sheets (AppPicker, ModulePicker) use `surface` color with 0dp shadow to match the theme.
- Home / recycle-bin / sync result card containers unified to `surface`, removing leftover `surfaceVariant` and `background` differences.
- Recycle-bin selected entries gain a `primaryContainer` translucent background feedback.
- `VaultDialog` gains an optional `containerColor` parameter for custom dialog backgrounds.
- Sends a status notification when LAN sync completes.
- LAN key exchange flow now ends by automatically showing a sync result card with local entry count, post-merge entry count, transferred bytes, and other stats.
- LAN sync result card completes local entry count, post-merge count, upload status, and verification status.

## 3.5.0 - 2026-07-14

### Added
- WebDAV gains OAuth 2.0 access tokens, Cookie / Session, and PKCS#12 client-certificate (mTLS) authentication; Android explicitly rejects NTLM/Kerberos when there is no generic domain credential interface, no longer producing fake connections.
- Every editable category can add a standalone attachment module with SAF multi-file import, deletion, SHA-256 integrity checks, and export; attachments are encrypted with the vault and sync across devices.
- Entering the sync page now automatically read-only checks the cloud drive and WebDAV, showing both sides' entries, recycle bins, pending merges, pending uploads, conflicts, remote-missing items, and check time.

### Security
- Tokens, cookies, mTLS, and domain authentication enforce HTTPS; single attachments limited to 16 MB, single modules 64 MB, up to 20 files; empty files, duplicate content, and malformed PKCS#12 files are rejected.
- The Android auth dropdown no longer shows NTLM and Kerberos, which the platform cannot reliably support; old configs fall back to Basic, while the backend keeps rejection checks.

### Improved
- Sync result cards add pre/post entry counts, remote size, deletion propagation, duplicate merging, upload and readback verification status; identical logical content skips meaningless remote rewrites.
- Attachment modules get two-tone icons consistent with the module visual system, using stacked documents and a paperclip to distinguish them from plain image modules.
- Settings expanded cards drop the black square ripple in favor of rounded low-alpha theme-color press feedback, and widen the title tap target.

## 3.4.4 - 2026-07-14

### Added
- A result card after cloud sync completes, clearly showing added, taken-from-remote, kept-local, keep-both, conflict, no-change, and cleaned counts.

### Improved
- Unlock flow split into background preparation plus post-animation commit: decryption, expired-entry cleanup, and list index building run in the background, and the ring/check animation is no longer interrupted by home-screen initialization and password checks.
- Startup account-file scanning and expired-account cleanup move off the UI thread; password checks and vault save are deferred until after the home screen's first frame.
- NAS, Nextcloud, ownCloud, and other compatible services' connection entries use the accurate "WebDAV" name.
- Cloud-drive state uses a decrypted deterministic logic fingerprint, ignoring file time, file size, re-encryption nonce, entry order, and JSON field order changes.

### Fixed
- Cloud document providers with lagging mtimes, metadata-only updates, or re-encrypted identical content wrongly reporting "remote changed".
- Post-decryption list index building and background tasks causing ring stalls or premature success-animation interruption.

---

## 3.4.3 - 2026-07-14

### Added
- Upload the encrypted vault to a user-chosen cloud drive through the Android system file picker.
- Cloud sync gains direct NAS and custom WebDAV connections, validating server and auth before connecting and decrypting verification after upload.
- WebDAV credentials stored encrypted with Android Keystore, with manual disconnect and local-credential clearing.
- Password check cards add risk, duplicate, and low-security password statistics with drill-down to the entries.
- Vault maintenance adds duplicate-entry comparison confirmation instead of merging directly.
- New secure note, server, and custom categories.
- Free-combining, reorderable modules with per-module sensitive flags.
- System Passkey Credential Provider on Android 14 and later, supporting Passkey creation and verification.
- First-launch batched runtime permission requests for camera, images, and Wi-Fi reading by system version.
- Autofill extended to browser web pages with linked-app matching still supported.
- New standalone "Sync" tab in the bottom navigation for LAN sync, backups, and import/export.
- Permanent deletion logs so permanent deletes propagate across devices.

### Improved
- Internal namespace migrated from `com.passmanager` to `com.vault`; the public app ID stays `app.fae.vault`, keeping existing installs and data directories.
- Web autofill adds source metadata parsing, target package identity validation, and login-form save-candidate extraction, reducing browser multi-field and wrong-source mis-fill risk.
- NAS / custom cloud linking changed to a WebDAV folder address, generating `vault_username.pmv` per current account; old full-file addresses auto-convert to parent-directory display. Relink and unlink continue to force master-password verification; unlink still requires a second confirmation.
- Bank-card and ID images keep entry-style preview with per-image deletion; gallery imports immediately auto-OCR and only fill unfilled fields.
- Card and ID modules in custom content add cross-device `images` image entries; camera or gallery imports auto-OCR with zoom preview, per-image deletion, duplicate filtering, and an 8-image cap.
- Enabling cloud sync requires master-password verification and acknowledging the risks; relinking requires master password; unlinking requires master password plus second confirmation, and unlink does not delete the remote vault file.
- Drive and NAS unified to "sync, upload overwrite, relink, unlink"; default sync performs pull, LWW merge, concurrency checks, upload, and readback verification.
- When linking existing cloud data you can choose sync-merge or forced overwrite; if the new-link verification or operation fails, the original link is preserved and the remote file is not silently overwritten.
- Drive linking defaults to choosing a directory and finding `vault_current_username.pmv`; the app refuses auto-creation when the directory already contains another vault, keeping a compatibility entry for directly selecting an existing file.
- Cloud directory linking adds file deletion, same-name replacement, multiple same-name files, and remote metadata-change detection; abnormal states block auto-rebuild/overwrite and prompt relink.
- OTP module adds camera scan and local image recognition; card and ID modules add camera/gallery OCR; address modules can read the current location on demand.
- Module types, algorithms, digit counts, periods, Wi-Fi encryption methods, database types, and ID types become dropdowns; linked apps support direct installed-app selection; images support preview and per-image deletion.
- Wi-Fi module adds camera scanning and local image-recognition import; multi-QR images can be chosen by SSID; open-network imports clear old passwords.
- Modules invoking the camera or system file picker pause auto-lock judgment and resume on return or cancel; current-location actions get immediate feedback.
- Unsaved drafts for new and edited entries persist across lock and resume editing on unlock; save, cancel, vault switching, or entering another editor clears old drafts.
- All password fields and ordinary fields marked sensitive support hide/show, plus edge handling for image counts, duplicate images, scan parameters, and permission denials.
- Custom-module long-press reordering reads live indices with a two-way-consistent 48dp swap threshold, fixing move-up-only and large-card drag sluggishness.
- Home page adds a Passkey virtual category centrally showing Passkeys created by the system Credential Provider, while keeping the login-plus-module sync format.
- Detail title card background now matches the new category icon main color.
- Recycle-bin entry icon circle backgrounds align with the new category icon colors.
- NAS and custom cloud merged into a unified WebDAV connection entry with authentication as a dropdown.
- QR import adds multi-code edge handling: filtered by OTP / Wi-Fi / sync purpose; live scanning only recognizes inside the viewfinder and requires continuous stability; gallery multi-codes can be explicitly selected.
- NAS/custom WebDAV adds ETag or SHA-256 concurrency detection, temp-file atomic replacement, directory creation, retry, HEAD fallback, and a 128 MB safety limit.
- WebDAV supports Basic, Digest, Bearer, and no-authentication modes, plus SHA-256 fingerprint pinning of self-signed HTTPS certificates.
- Cloud configuration isolated per vault; switching accounts does not reuse another account's remote addresses or credentials.
- Secure notes included in sensitive-content second verification scope.
- Removed Google Drive and Microsoft OneDrive official account direct connections, OAuth tokens, and app-specific hidden directories; only system file picker upload remains.
- Cloud-drive upload no longer shows a connecting state; the connection indicator is only for WebDAV, explicitly noting remote sync is managed by the drive app.
- Drive and NAS/WebDAV keep independent link states: not shown when unlinked, red on recent verification failure, green on success.
- Settings groups auto-lock, sensitive-content verification, and clipboard clearing under "Security"; recycle-bin cleanup and password check under "Vault maintenance".
- Unlock wait animation flows continuously into a 12 o'clock-starting ring and check animation.
- Tapping the current bottom-nav item again returns to the top of the page.
- Optimized target-app list continuous scrolling, icon caching, background scanning, and battery use.
- The manual sync address input rises automatically with the keyboard.
- Secondary-page icon backgrounds match category icon main colors.
- Bottom navigation reordered to Home, Recycle Bin, Sync, Settings.
- Login category horizontal tag scrolling auto-scrolls the selected tag into view.
- Home shows total valid entry count while keeping category ordering.
- Detail page shows linked app package names; Passkey key material cannot be hand-edited.
- Returning to the entry list preserves list position; after lock, the app restores the pre-lock page and state.
- Redesigned category and module icons; key icon centering optimized.
- Stats and list refresh immediately after vault maintenance.
- Sensitive-content second verification moved below auto-lock.

### Fixed
- OTP scanning imports only TOTP and HOTP, rejecting invalid OTP types.
- Recycle-bin operations update timestamps so delete, restore, and update participate correctly in LWW merges.
- Strictly merges different-ID entries that are identical except one missing a package name.
- Permanently deleted entries no longer resurrect in later syncs.
- Linked-app package names fully written into vault, backup, and sync data.

---

## 3.2.2 - 2026-07-12

- Added system autofill service and app-package-name association.
- Improved autofill unlock, credential selection, and app matching.
- Added auto-lock settings and restored the lock overlay style.

## 3.1.1 - 2026-07-11

- Added QR-code and manual-address LAN sync.
- Added sponsorship support and a non-GMS scanner fallback.
- Improved list performance, recycle-bin multi-select, and scanner lock behavior.

## 3.0.0 - 2026-07-11

- Updated home, login, search, navigation, and dialog UI.
- Added login tag horizontal scrolling and category quick-add.
- Improved breach check, list indexing, and search performance.

## 2.5.5 - 2026-07-10

- Vault upgraded to segmented-encryption V2 format with legacy-format compatibility.
- Fixed soft-deleted accounts and same-name import conflicts.

---

## [2.4.8] — 2026-06-27

### Changed

- Breach-check data contract aligned with the desktop client per the "Password Breach Check & List Pinning Logic" spec
  - Field renames: `_breach_count` → `leak_pwned_count`, `_leak_checked_at` → `leak_checked_at`, plus new `leak_check_revision`, `leak_common_weak`
  - Cache validity keyed on `leak_check_revision == updatedAt` (§6.1)
  - `isEntryLeaked` prefers the cache and falls back to the local dictionary when missing (§9)
  - `needsOnlineCheck` separated into its own logic (§6.2)
  - Background checks add revision guards and same-password dedupe (§8)
  - List sorting uses `compareBy<Entry> { !isEntryLeaked }.thenBy { titleSortKey }` per §10.1
- Expired/expiring entries no longer auto-pin to the top

### Fixed

- Breach-check scope corrected: only login (password), wifi (wifi_password), api_key (api_key) are checked; api_secret and credit_card/id_card/otp types are excluded

---

## [2.4.6] — 2026-06-27

### Added

- Settings → breach auto-check interval: 0–30 day slider, default re-check every 5 days; 0 = auto-check off
- On-demand checking: scanning triggers only when never checked / interval due / password modified

---

## [2.4.5] — 2026-06-27

### Added

- Bank-card last-4 digits auto-derived from the full card number instead of manual entry; the entry editor gains a `ReadOnlyField` component
- Expired/expiring and breached entries auto-pin to the top (breach first, expiry second), with `#Breached`/`#Expired` virtual filter chips in the category bar
- Multi-format CSV import compatibility: auto delimiter detection (comma/semicolon/tab), Chinese/English column-name aliasing (Bitwarden/1Password and common formats), and type inference from fields when no type column exists
- **Auto breach scan**: after unlock, background detection of all unchecked entries, local dictionary first (millisecond) then online Pwned Passwords (500ms spacing to avoid rate limits); results cached to `_leak_checked_at`/`_breach_count`, confirmed-clean entries are not rescanned
- Pwned Passwords online results persisted to the entry `_breach_count` field on edit; list/detail cards read the breach badge directly instead of editing-time hints only

### Changed

- Breach check extended from LOGIN-only to all entries with password-like fields (API_KEY api_key/api_secret, WIFI wifi_password, CREDIT_CARD cvv/withdrawal_password)

### Fixed

- Non-LOGIN entries with breached passwords not showing the "Breached" badge
- Public breach (Pwned Passwords online) detections showing no hint on cards/detail

---

## [2.4.0] — 2026-06-27

### Added

- Bank-card expiry auto-formatting: turning valid after 4 digits into MM/YY, with blur-time fallback formatting
- Card-number auto-spacing every 4 digits (`VisualTransformation`, display-only; stored value stays numeric)
- Dedicated one-time-code icon: authenticator-style double-plus inside horizontal bars, fully distinct from the login key icon

### Changed

- **VaultListScreen refactored into a paged list**: `HorizontalPager` implements 5 categories (Login / Wi-Fi / Bank Card / ID / API Key) swiping left-right, each category keeping its own `LazyListState` without losing scroll position
- The bottom `CategoryNavBar` is always visible, no longer scrolling away
- The right A-Z-# alphabet index bar shows/hides with scroll state (`AnimatedVisibility`)
- The tag filter bar (login category only) stays permanent, removing scroll-hide animation for visual stability
- Add-menu (FAB dropdown) and tag-rename menu position dynamically with button width, no longer overlapping
- `NavigationBarItem` replaced by a custom `Box + Icon + Text`; selected state uses a color block + rounded background; minimum 64dp height for gesture-navigation bars
- "API Key" tab unified to "密钥" (API Key)
- Recycle-bin title changed from "回收站 (n)" to "回收站-n"
- Add-FAB menu category order follows user ordering, consistent with the bottom navigation bar
- Settings OTP icon updated to the new icon
- Release builds enable R8 minification (`isMinifyEnabled = true`)

### Fixed

- Sidebar index landing offset in paged mode due to `leakedCount` shift: `AlphabetSidebar` accepts `leakedCount` and skips the breached segment in index mapping
- Auto-lock (idle timeout / background) followed by unlock now auto-launches biometrics without tapping the "biometric unlock" button

---

## [2.3.3] — 2026-06-23

### Changed

- Account deletion is now soft-delete: marked with `deletedAt` into an implicit recycle bin, permanently purged 30 days later by `VaultRegistry.purgeExpired` on the next launch; users can trigger the restore dialog by "create account" with the same name on the login page, keeping the fingerprint binding valid — a safe grace period
- `VaultRegistry.list()` / `current()` filter marked accounts; `markForDeletion` only writes to the registry SharedPreferences; physical `.pmv`/`.bak`/`.recovery`/Keystore aliases survive until true expiry
- `VaultViewModel` adds `restoreVault` / `purgeVaultNow` / `isTrashed` and `trashedVaults` StateFlow; startup calls `purgeExpired()` to clear expired records
- The recycle bin is hidden from Settings (avoiding accidental misuse); `WelcomeScreen` / `UnlockScreen` hits the same-name recycle-bin entry after "create account" submit and pops "restore account" for the user to restore or rename

### Fixed

- Wi-Fi QR scan showing immediate "scan failed" after granting authorization: root cause is GMS Code Scanner being an on-demand dynamic module; the first `startScan` call fails before the module is ready, indistinguishable from a genuine scan failure
- Fix: `WifiQr.areModulesAvailable` probes module installation first, toasts "first use, downloading scan dependency, please wait…" then runs `ensureScannerModuleInstalled` before opening the camera
- Returning during scanning no longer pops "scan failed"/"scan cancelled"; unified silent; only real scan errors prompt

## [2.3.2] — 2026-06-23

### Fixed

- Digit-starting entries (e.g. "123微博") taking pinyin initials after ICU transliteration, breaking the Y/Z sidebar segments: `Pinyin.firstLetter` now checks whether the first character is a digit and returns `'#'` directly
- Breached entries pinned to the `visible` list head shifting later tags: `AlphabetSidebar` receives `leakedCount` and skips the breached segment in `firstIndexFor`

## [2.3.1] — 2026-06-22

### Fixed

- Sidebar alphabet index dragging into the lower half lands Y/Z wrong: `Arrangement.SpaceEvenly` inserts extra gaps at top/bottom, laying out 27 letters into 28 equal parts, which mismatches the 27-equal-part slope of `letterAt(y) = (y / (heightPx/27)).toInt()`; the drift grows downward. Each letter now sits in its own `Box(Modifier.weight(1f))` splitting height evenly, each slot exactly `heightPx/27`, with touch mapping strictly aligned to visual position

---

## [2.3.0] — 2026-06-22

### Added — Self-written document scan camera (non-GMS devices)

- New CameraX-based `CameraScanActivity` replacing the old system-camera fallback path
- Live viewfinder: CameraX `ImageAnalysis` samples the YUV Y channel through self-written edge detection, drawing a yellow rectangle outline over the preview letterbox, hugging the document edges across 5–10 frames
- Review / manual crop: after the shot, a review screen shows an initial crop box = the ROI detected in the last viewfinder frame (normalized by `rotationDegrees` to display orientation); users can scale any of 4 corners independently or drag to pan; minimum 6% size; the cropped JPEG is generated and returned only on confirm

### Added — Pinyin sorting and indexing for Chinese

- `Entry.titleSortKey` cached property uses ICU `Han-Latin; Latin-ASCII; Lower` transliteration: 「苹果」→ "ping guo", sorting together with 「Apple」 under a unified Latin comparison
- Main list `VaultOps.sortedByTitle` uses `titleSortKey`; sidebar alphabet index `initialOf` groups by pinyin initial (苹果 → P, 百度 → B), no longer cramming everything into `'#'`
- The transliterator is a single app-wide singleton (ICU `Transliterator` is read-only and thread-safe)

### Changed — Document edge detection algorithm rewrite

- Adaptive threshold switches from "max·25%" to "median of the projected 5–95% interior × 1.8 + absolute floor 800": a single hot spot no longer blows out the threshold and misses weak edges
- Sobel split into per-axis projection: `|Gx|` accumulated per column only for left/right edges, `|Gy|` accumulated per row only for top/bottom edges — card interiors are mostly horizontal text strokes (contributing to mid-`|Gy|`) and no longer misdetected as edges by the left/right pass
- Edge finding changes from "first above-threshold pixel scanning inward" to "argmax in the outer 45% region + threshold check": occasional interior texture above threshold is no longer treated as a card edge
- Added 3×3 mean filtering + 1D projection smoothing (radius 3) to suppress single-pixel noise

### Changed — Static QR decoding without ML Kit

- `WifiQr.scanFromUri` uses local ZXing decoding (`MultiFormatReader + HybridBinarizer` + a second try with inversion + >1600px auto sub-sampling against OOM)
- Removed the `com.google.mlkit:barcode-scanning:17.3.0` dependency; the GMS live-scan UI still comes from `play-services-code-scanner`, and `Barcode.FORMAT_QR_CODE` is provided by its transitive `barcode-scanning-common`

### Fixed

- **Non-Google camera photo-confirm crash**: all downstream exceptions in the `takePictureLauncher` callback (image reading / EXIF decode / OCR errors) are caught by try/catch and toasted; `ocrBusy` resets on user cancel, camera error, and processing failure paths, preventing a permanently spinning button
- **Manual crop 4-corner drag "won't obey"**: `pointerInput` coroutines outlive recomposition and the original closure captured static copies of `cropRect / dispW / dispH / ox / oy` from first composition; now wrapped in `rememberUpdatedState` so gesture callbacks read the latest values and hit-testing/increments track the real frames

### Changed

- Settings → Appearance dropdown width uses `onSizeChanged` to measure the button's real width → `DropdownMenu` with `Modifier.width(buttonWidthDp)`, equal to the trigger button; the old `fillMaxWidth(0.9f)` was too narrow on some screens

---

## [2.2.2] — 2026-06-15

### Fixed

- Fingerprint/biometric-template change leaves the "fingerprint unlock" button silently unresponsive: catches `KeyPermanentlyInvalidatedException`, auto-clears the invalid key, hides the button, tells the user to use the master password, and guides re-binding in settings
- Enabling fingerprint in settings also lacked an onFailure fallback; now reports per-case as BiometricCancelled / BiometricKeyInvalidated / other

### Changed

- Settings → Appearance switches from three side-by-side buttons to a dropdown (visually aligned with "master password recovery" and similar items)

---

## [2.2.1] — 2026-06-15

### Added — Cross-account vault merge guard

- `.pmbak` encrypted backup format upgraded to v2, carrying `syncMeta.deviceId` (vault lineage identifier) and `exportEpoch`, letting the importing side judge "is this the same vault"
- Backup import auto-compares lineage:
  - **Same account vault** → silent LWW merge (as before)
  - **Different account vault / old backup missing lineage info** → "cross-account merge warning" dialog, requiring explicit confirmation; cancel keeps local data untouched
- `BackupCodec.importFrom` returns `BackupPayload` (with syncMeta and exportEpoch) instead of just `List<Entry>`
- `spec/SYNC_V2.md §7.5`: lineage guard spec; the desktop side must implement the same logic to avoid cross-account mis-merges

### Tests

- `SyncV2IntegrationTest` adds 3 cases: BackupPayload with syncMeta round-trip, v1 legacy-backup deserialization compatibility, and lineage-distinction logic

---

## [2.2.0] — 2026-06-15

### Added (Sync v2 — multi-device bidirectional sync groundwork)

- Vault schema upgrade: `VaultPayload` adds `syncMeta.deviceId` (UUID assigned at first vault creation) and `exportEpoch` (local clock refreshed on every write)
- Encrypted `.pmbak` import switches to **LWW (Last-Writer-Wins) merge**: matched by `id`, compared by `updatedAt`; same-second concurrency auto-keeps both, no more user OVERWRITE / SKIP choice
- Deletion uses **tombstones**: `Entry.deletedAt` marks deletion time; tombstone entries propagate with sync so "deleted on A" reaches B and deletes automatically
- "Resurrection" semantics: if B edits an entry after A deleted it, the merge restores B's version
- Clock drift calibration: the merging side computes skew as `localNow - exportEpoch`, translating remote timestamps to the local baseline
- Design/interop spec in `spec/SYNC_V2.md`; cross-device test vectors in `spec/sync_v2_fixtures.json`

### Changed

- Deletion no longer "moves to a recycle-bin table"; it stamps `deletedAt` tombstones in the main list, auto-filtered by UI / search / sort
- `VaultListScreen` main list, entry counts, and tag sources now look only at active entries
- The `VaultListScreen` top-bar recycle-bin badge counts `entries` with `deletedAt != null`
- Plaintext CSV export excludes tombstone entries
- Settings `ImportPolicyDialog` no longer used for `.pmbak` import (LWW needs no policy), still kept for the CSV path

### Migration

- Old v1 vaults auto-migrate at first decode under 2.2.0:
  - Legacy `trash` arrays merge into `entries` (keeping `deletedAt`), clearing `trash`
  - `syncMeta.deviceId` generated
  - The next save persists v2 format

### Tests

- `VaultOpsTombstoneTest` (6): tombstone delete / restore / purge / purgeAll / purgeExpired
- `SyncV2MergeTest` (10): 8 core spec scenarios + clock calibration + combined stats
- `SyncV2IntegrationTest` (2): v1→v2 end-to-end + GC
- `VaultCryptoTest` (6): including new exportEpoch and deviceId migration cases

---

## [2.1.7] — 2026-06-15

### Changed

- Detail-page hidden sensitive fields use a fixed 6 dots, no longer varying with password length (preventing password-length inference)
- New entries return directly to the main page after saving; editing existing entries still stays on the detail page

### Fixed

- "Cancel" and "Keep a copy" buttons visually overlapping on some screens in the conflict dialog

### Added (internal)

- `spec/SYNC_V2.md` + `spec/sync_v2_fixtures.json`: multi-device bidirectional sync spec (entry-level LWW + tombstones + clock calibration) for joint desktop implementation; Android lands it in v2.2.0

---

## [2.1.6] — 2026-06-14

### Changed

- CSV-export risk warning dialog removes the redundant red text "the next step needs to verify your current master password again" — already verified in-session, no need to re-prompt; the wording was misleading

---

## [2.1.5] — 2026-06-14

### Changed

- Settings gate is now "session-scoped": verifying the master password once within a Settings visit covers the session; leaving and re-entering re-verifies
- Irreversible / high-privilege operations still force per-use verification: delete account, change master password

---

## [2.1.4] — 2026-06-14

### Fixed

- UnlockScreen account-switcher's create-account recovery-key dialog also gets destroyed (2.1.3 only fixed the WelcomeScreen path)
- Reused `InitialRecoverySetupDialog` as internal, shared within the package; both create paths run the two-step "account + master password → recovery key" sequence

---

## [2.1.3] — 2026-06-14

### Fixed

- Create-account flow: the recovery-key setup dialog gets destroyed when `createNewVault` triggers navigation, leaving no time to interact
- Changed to a two-step sequence inside the welcome page: step one account name + master password → step two recovery key (save and enter / skip)
- The dialog does not dismiss on outside taps; must choose explicitly; users who skip are covered by the 24h periodic reminder on the main page

---

## [2.1.2] — 2026-06-14

### Added

- Self-built lightweight Markdown rendering: the changelog / privacy-policy dialogs in "About" render headings, lists, tables, bold, inline code, dividers, and link styling instead of plain text

---

## [2.1.1] — 2026-06-13

### Added

- Settings — "Import and merge from CSV": parses the same format as `CsvExporter`, reusing ImportPolicyDialog for conflicts
- Settings — plaintext CSV export risk warning dialog (4 notes) before master-password verification → path selection

---

## [2.1.0] — 2026-06-13

### Added

- App picker becomes a Material 3 ModalBottomSheet: refined list + search + domestic-ROM rejection fallback guidance ("go to settings to enable")
- Online Pwned Passwords k-anonymity query: top 5 SHA-1 chars + Add-Padding, local suffix comparison, full hash never uploaded
- Breached login entries auto-pin to the top for immediate risk visibility
- Settings — clipboard auto-clear duration (0/15/30/60/120/180/300/600 seconds, 0 = never clear)
- Settings — sensitive-content second verification switch; turning off forces master-password verification
- Settings — About card: developer / contact email / privacy policy / changelog

### Changed

- Lock button moves to the top-bar left navigationIcon, physically separated from the right-side recycle bin / settings to avoid mis-taps
- Password field and "generate" button heights unified at 56dp with bottom alignment
- Long titles (account names, cards, detail-page titles) unified with ellipsis
- applicationId changed from `com.passmanager` to `app.fae.vault`

### Fixed

- Domestic-ROM "read app list" consent not refreshing the first time: ON_RESUME re-pull + short-poll on denial

### Removed

- Dead code: old `PermissionUtil.kt`, `os/AppPicker.kt`

---

## [Unreleased] — Pre-launch hardening

### Added

- Startup auto-cleanup of `cacheDir/img_share` / `img_capture` leftovers (decrypted images may remain after a crash)
- Copying sensitive content auto-clears the clipboard after 60 seconds (unless you overwrite it)
- App Bundle build config: language / density / ABI splits; `bundleRelease` directly produces an AAB
- Project root gains `README.md`, `PRIVACY_POLICY.md`, `CHANGELOG.md`

### Changed

- `CardParser` and `WifiQr` add input length limits; malicious OCR / QR input cannot stall parsing
- `VaultRepository` write path adds a `finally` fallback cleanup of `.pmv.tmp`
- ProGuard rules cover `com.passmanager.crypto` / `security` / enum `valueOf` reflection paths

### Removed

- `EntryEditScreen` OCR exception `printStackTrace()` (avoiding stack traces leaking entry fragments to logcat)

### Security

- `FLAG_SECURE` everywhere: screenshots / recordings / system casting globally disabled; recent-task cards show no content
- Clipboard marked `IS_SENSITIVE` on Android 13+

---

## [1.1.0] — 2026-06-13

### Added

- A one-time check animation before switching to the main UI after successful unlock
- Camera / gallery runtime permission requests (system prompt on the first use of each feature)
- "Read installed apps list" user consent dialog (appears on first new-login entry)

### Fixed

- The reminder dialog in AppRoot no longer repeats when enabling "set recovery key" from settings

### Removed

- Dead-code cleanup: `Entry.expiryStatus()` / `expiryDateStr()` etc.
- Legacy path cleanup: `imageKeyLegacy`, `IdleLockPref` minute-key migration, `VaultRegistry` single-vault migration

---

## [1.0.1]

- Added recycle-bin timeout cleanup setting
- Search box debounce removed

## [1.0.0]

- Entry detail-page bottom action bar
- "No tags" chip counts login type only

## [0.1.0]

- Initial release: multi-account vaults, 5 entry types, scrypt + AES-256-GCM encryption, biometrics, Wi-Fi QR, OCR auto-fill
