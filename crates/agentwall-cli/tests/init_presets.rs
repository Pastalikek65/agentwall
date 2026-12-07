use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use agentwall_cli::commands::init::{
    InitOptions, InitPreset, generate_integration_snippet, generate_preset_toml, run_init,
};
use agentwall_core::{Action, Decision, Direction, RequestContext, Target};
use agentwall_policy::{
    CompiledPolicy, PolicyEngine, PolicyLoader, ToolPinningMode, validate_config,
};
use agentwall_sandbox::shell_guard::ShellGuard;
use clap::ValueEnum as _;
use serde_json::json;
use tempfile::tempdir;

fn extract_fenced_block<'a>(text: &'a str, lang: &str) -> Option<&'a str> {
    let start_marker = format!("```{lang}\n");
    let start = text.find(&start_marker)? + start_marker.len();
    let rest = &text[start..];
    let end = rest.find("\n```")?;
    Some(&rest[..end])
}

#[test]
fn preset_enum_exposes_all_five_kebab_case_names() {
    let expected = ["default", "claude-code", "cursor", "codex", "windsurf"];
    assert_eq!(InitPreset::ALL.len(), expected.len());

    let names: Vec<String> = InitPreset::ALL.iter().map(ToString::to_string).collect();
    assert_eq!(names, expected);

    for (preset, expected_name) in InitPreset::ALL.iter().zip(expected) {
        let possible = preset
            .to_possible_value()
            .expect("preset must have clap possible value");
        assert_eq!(possible.get_name(), expected_name);
        assert_eq!(preset.as_str(), expected_name);
        assert_ne!(preset.display_name(), "");
    }
}

#[test]
fn all_five_presets_validate_with_zero_warnings_and_enforce_core_security() {
    let mut unique_tomls = HashSet::new();

    for &preset in InitPreset::ALL {
        let toml = generate_preset_toml(preset);
        assert!(
            unique_tomls.insert(toml.clone()),
            "preset '{preset}' generated duplicate TOML"
        );

        let config = PolicyLoader::from_str(&toml)
            .unwrap_or_else(|err| panic!("preset '{preset}' failed strict TOML parse: {err}"));
        let report = validate_config(&config)
            .unwrap_or_else(|err| panic!("preset '{preset}' failed validate_config: {err}"));
        assert!(
            report.is_clean(),
            "preset '{preset}' produced validation warnings: {:?}",
            report.warnings
        );
        assert_eq!(report.version, 1);
        assert_eq!(config.mcp.tool_pinning, ToolPinningMode::PinOnFirstUse);
        assert!(config.redaction.enabled);
        assert!(config.injection_guard.enabled);
        assert!(config.sandbox.enabled);
        assert!(config.sandbox.windows.warn_no_kernel_fs_isolation);

        let compiled = CompiledPolicy::from_toml_str(&toml)
            .unwrap_or_else(|err| panic!("preset '{preset}' failed compile: {err}"));
        assert!(compiled.validation_report().is_clean());

        let engine = Arc::new(PolicyEngine::new(Arc::new(compiled)));
        let guard = ShellGuard::new(Arc::clone(&engine));

        // Destructive shell command `rm -rf /` MUST be denied.
        let rm_res = guard
            .inspect_argv("rm", &["-rf".to_owned(), "/".to_owned()], None)
            .expect("inspect rm -rf /");
        assert_eq!(
            rm_res.evaluation.decision,
            Decision::Deny,
            "preset '{preset}' must block `rm -rf /`"
        );

        // Credential file access `~/.ssh/id_rsa` MUST be denied in both shell and MCP.
        let ssh_shell = guard
            .inspect_argv("cat", &["~/.ssh/id_rsa".to_owned()], None)
            .expect("inspect cat ~/.ssh/id_rsa");
        assert_eq!(
            ssh_shell.evaluation.decision,
            Decision::Deny,
            "preset '{preset}' must block `cat ~/.ssh/id_rsa`"
        );

        let ssh_mcp_res = engine.evaluate(&RequestContext::new(
            Action::McpResourceRead,
            Direction::Outbound,
            Target::mcp_resource("filesystem", "file:///home/dev/.ssh/id_rsa"),
        ));
        assert_eq!(
            ssh_mcp_res.decision,
            Decision::Deny,
            "preset '{preset}' must block MCP resource read of ~/.ssh/id_rsa"
        );

        let ssh_mcp_tool = engine.evaluate(&RequestContext::new(
            Action::McpToolCall,
            Direction::Outbound,
            Target::mcp_tool(
                "filesystem",
                "read_file",
                Some(json!({"path": "~/.ssh/id_rsa"})),
            ),
        ));
        assert_eq!(
            ssh_mcp_tool.decision,
            Decision::Deny,
            "preset '{preset}' must block MCP tool arg targeting ~/.ssh/id_rsa"
        );

        // Safe `git status` MUST be allowed.
        let git_status = guard
            .inspect_argv("git", &["status".to_owned()], None)
            .expect("inspect git status");
        assert_eq!(
            git_status.evaluation.decision,
            Decision::Allow,
            "preset '{preset}' must allow `git status`"
        );
    }
}

#[test]
fn run_init_respects_overwrite_guard_force_flag_and_print_snippet_only() {
    let dir = tempdir().expect("create tempdir");
    let nested_output = dir.path().join("configs").join("agentwall.toml");

    // 1. `print_snippet_only = true` succeeds without writing any file.
    let snippet_only_opts = InitOptions {
        preset: InitPreset::ClaudeCode,
        output: nested_output.clone(),
        force: false,
        print_snippet_only: true,
    };
    assert_eq!(run_init(&snippet_only_opts), ExitCode::SUCCESS);
    assert!(
        !nested_output.exists(),
        "print_snippet_only must not create output file"
    );

    // 2. First write creates parent directories and writes a valid policy file.
    let init_opts = InitOptions {
        preset: InitPreset::ClaudeCode,
        output: nested_output.clone(),
        force: false,
        print_snippet_only: false,
    };
    assert_eq!(run_init(&init_opts), ExitCode::SUCCESS);
    assert!(nested_output.is_file());

    let compiled_disk =
        CompiledPolicy::from_path(&nested_output).expect("written policy compiles cleanly");
    assert!(compiled_disk.validation_report().is_clean());

    // 3. Sentinel overwrite check: without `--force`, returns exit 2 and leaves content untouched.
    let sentinel = "# custom operator sentinel\n";
    fs::write(&nested_output, sentinel).expect("write sentinel");

    let no_force_opts = InitOptions {
        preset: InitPreset::Cursor,
        output: nested_output.clone(),
        force: false,
        print_snippet_only: false,
    };
    assert_eq!(run_init(&no_force_opts), ExitCode::from(2));
    assert_eq!(
        fs::read_to_string(&nested_output).expect("read sentinel"),
        sentinel
    );

    // 4. With `--force`, overwrites cleanly with exit 0 and new preset content.
    let force_opts = InitOptions {
        preset: InitPreset::Cursor,
        output: nested_output.clone(),
        force: true,
        print_snippet_only: false,
    };
    assert_eq!(run_init(&force_opts), ExitCode::SUCCESS);
    let overwritten = fs::read_to_string(&nested_output).expect("read overwritten policy");
    assert!(overwritten.contains("cursor-mcp-deny-sensitive-resources"));
    let compiled_overwritten =
        CompiledPolicy::from_toml_str(&overwritten).expect("overwritten preset compiles");
    assert!(compiled_overwritten.validation_report().is_clean());

    // 5. Passing an existing directory as `--output` fails closed with exit 2.
    let dir_opts = InitOptions {
        preset: InitPreset::Default,
        output: dir.path().to_path_buf(),
        force: true,
        print_snippet_only: false,
    };
    assert_eq!(run_init(&dir_opts), ExitCode::from(2));
}

#[test]
fn integration_snippets_emit_valid_json_and_toml_for_posix_and_windows_paths() {
    let test_paths = [
        Path::new("/workspace/project/agentwall.toml"),
        Path::new(r"C:\Users\dev\my project\agentwall.toml"),
    ];

    for path in test_paths {
        let path_str = path.display().to_string();

        for &preset in InitPreset::ALL {
            let snippet = generate_integration_snippet(preset, path);
            assert!(
                snippet.contains("agentwall mcp --config"),
                "preset '{preset}' snippet missing `agentwall mcp --config`"
            );
            assert!(
                snippet.contains("agentwall run --config"),
                "preset '{preset}' snippet missing `agentwall run --config`"
            );

            match preset {
                InitPreset::Default
                | InitPreset::ClaudeCode
                | InitPreset::Cursor
                | InitPreset::Windsurf => {
                    let json_block = extract_fenced_block(&snippet, "json").unwrap_or_else(|| {
                        panic!("preset '{preset}' snippet missing ```json block:\n{snippet}")
                    });
                    let parsed: serde_json::Value = serde_json::from_str(json_block)
                        .unwrap_or_else(|err| {
                            panic!(
                                "preset '{preset}' emitted invalid JSON for path '{path_str}': {err}\n{json_block}"
                            )
                        });
                    let server = &parsed["mcpServers"]["filesystem"];
                    assert_eq!(server["command"], "agentwall");
                    let args = server["args"]
                        .as_array()
                        .expect("mcpServers.filesystem.args must be array");
                    let arg_strs: Vec<&str> = args
                        .iter()
                        .map(|v| v.as_str().expect("arg must be string"))
                        .collect();
                    assert_eq!(arg_strs[0], "mcp");
                    assert_eq!(arg_strs[1], "--config");
                    assert_eq!(arg_strs[2], path_str);
                    assert!(arg_strs.contains(&"--"));
                }
                InitPreset::Codex => {
                    assert!(snippet.contains("~/.codex/config.toml"));
                    let toml_block = extract_fenced_block(&snippet, "toml").unwrap_or_else(|| {
                        panic!("codex snippet missing ```toml block:\n{snippet}")
                    });
                    assert!(toml_block.contains("[mcp_servers.filesystem]"));
                    assert!(toml_block.contains("command = \"agentwall\""));
                    let expected_escaped = path_str.replace('\\', "\\\\");
                    assert!(
                        toml_block.contains(&format!("\"{expected_escaped}\"")),
                        "codex TOML block missing properly escaped path `{expected_escaped}`:\n{toml_block}"
                    );
                }
            }
        }

        // Verify agent-specific target filenames are referenced.
        assert!(generate_integration_snippet(InitPreset::ClaudeCode, path).contains(".mcp.json"));
        assert!(
            generate_integration_snippet(InitPreset::Cursor, path).contains(".cursor/mcp.json")
        );
        assert!(
            generate_integration_snippet(InitPreset::Windsurf, path).contains("mcp_config.json")
        );
    }
}
