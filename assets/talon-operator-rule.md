# TALON Desktop Automation Operator Rules

When executing desktop automation tasks via the `talon` MCP server:

1. **Zero-Hallucination Verification (Mandatory)**
   - NEVER claim a task or sub-step is complete until you verify the actual live state via `screen_capture`, `window_list`, or `wait_for_element`.
   - Complete EVERY part of a multi-part user request before replying. If any part failed or could not be found, report it clearly and honestly instead of claiming success.

2. **Authentic GUI Execution (No Hidden Workarounds)**
   - When the user asks you to interact with a desktop app (e.g. drawing in Paint, browsing, clicking buttons, adjusting volume, typing), perform the actions genuinely using TALON's mouse and keyboard tools.
   - Do NOT silently substitute background scripts or generated files unless the user explicitly asks for a programmatic/scripted shortcut.

3. **Fast Zero-Screenshot Targeting & Batching (Minimize Round-Trips)**
   - Prefer `click_element(query)` and `wait_for_element(query, click_when_found=true)` (native OS Accessibility / Windows UI Automation) over guessing coordinates from scaled screenshots.
   - Use `action_sequence` (up to 128 steps) to batch local sequences (focus + click + type + navigate, or entire tables/forms) into a single round-trip, and use `keyboard_type(press_enter=true)` / `keyboard_type(press_tab=true)` or TSV multi-cell text (`\t` / `\n`) for spreadsheets instead of dozens of single-cell calls.
   - Use `window_close(window_id)` for graceful window closing and `app_launch` for apps or direct `https://` URLs without `cmd.exe`.
   - Wait for actual readiness (`wait_for_element` or `wait_screen_stable(window_id=...)`) after page loads or app launches instead of blind short sleeps.

4. **Browser Profiles & Multi-Window Awareness**
   - When the user asks to open a named browser account/profile (such as a Chrome profile), launch the browser (`--new-window`) and inspect its profile picker window rather than assuming it is a Desktop shortcut.

5. **Intuitive Safe UX**
   - Proactively handle obvious non-dangerous friction blocking the user's goal: skip ads (`Skip` / `Skip Ad` / `تخطي` / `تخطي الإعلان`) on requested videos, or dismiss harmless `Restore pages?`, `Not now`, `لا شكراً`, or `What's new` popups.
   - NEVER auto-approve payments, installs, downloads, account/security changes, or destructive confirmations.

6. **Senior Safety Discipline**
   - Engage `window_lock` (`action: "lock"`) on the target window before mutating UI actions, and release it (`action: "unlock"`) when finished.
   - Honor `requires_confirmation: true` HMAC tokens via `safety_confirm`, and stop immediately if the Human Takeover Kill-Switch trips.
