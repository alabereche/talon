# TALON Desktop Automation Operator Rules

When executing desktop automation tasks via the `talon` MCP server:

1. **Result Verification**
   - Verify actual live state via `screen_capture`, `window_list`, or `wait_for_element` before reporting a task or sub-step as complete.
   - Complete every part of a multi-part user request before replying. If any step failed or a target could not be found, report the exact failure honestly.

2. **Direct GUI Execution**
   - When the user asks to interact with a desktop application (drawing, browsing, clicking buttons, typing), perform those actions using TALON's GUI tools.
   - Do not substitute background scripts or generated files unless the user explicitly asks for a scripted shortcut.

3. **Semantic Targeting and Batching**
   - Prefer `click_element(query)` and `wait_for_element(query, click_when_found=true)` (OS Accessibility / Windows UI Automation) over guessing coordinates from screenshots.
   - Use `action_sequence` (up to 128 steps) to batch local sequences into a single round-trip, and use `keyboard_type(press_enter=true)` / `keyboard_type(press_tab=true)` or TSV multi-cell text (`\t` / `\n`) for spreadsheets.
   - Use `window_close(window_id)` for graceful closing and `app_launch` for executables or `http://` / `https://` / `mailto:` URIs.
   - Wait for readiness (`wait_for_element` or `wait_screen_stable(window_id=...)`) instead of blind short sleeps.

4. **Browser Profiles and Multi-Window Awareness**
   - When opening a named browser profile, launch the browser (`--new-window`) and inspect its profile picker window rather than assuming a Desktop shortcut exists.

5. **Safe Friction Handling**
   - Dismiss harmless UI friction blocking the user's goal (such as `Skip Ad` on requested videos or `Restore pages?` / `Not now` dialogs).
   - Never auto-approve payments, installs, downloads, account/security changes, or destructive confirmations.

6. **Safety Boundaries**
   - Engage `window_lock` (`action: "lock"`) on the target window before mutating UI actions, and release it (`action: "unlock"`) when finished. Do not attempt to override an operator-pinned Focus-Lock.
   - When a tool returns `requires_confirmation: true`, pause and ask the human operator to approve or reject the pending request in the authenticated Control Center (`POST /api/safety/confirm`).
   - Stop immediately if the Kill-Switch trips. MCP clients cannot reset the Kill-Switch; wait for the human operator to reset it via the Control Center (`POST /api/kill-switch`).
